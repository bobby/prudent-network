//! Prometheus text format emission (Phase 1D.5 / ADR-0036).
//!
//! Implements the subset of the Prometheus exposition format v0.0.4
//! the metrics surface needs:
//!
//! - `# HELP <name> <description>\n`
//! - `# TYPE <name> {counter|gauge}\n`
//! - `<name> <value>\n` (one sample, no labels)
//!
//! Format reference: <https://github.com/prometheus/docs/blob/main/content/docs/instrumenting/exposition_formats.md>
//!
//! # Why hand-rolled
//!
//! The `prometheus` crate ships a fully-featured client library, but
//! the project's dependency baseline (ADR-0001) keeps adds minimal +
//! pin-reviewed. Six counters + one gauge in fixed-name form is ~50
//! LoC of emission; importing `prometheus` for that is ~30
//! transitive crates worth of pull. Hand-rolling also locks the
//! exact text shape in unit tests — no surprise upstream changes.
//!
//! Labels are NOT supported (yet). The current single-Site
//! daemon shape per ADR-0035 means every metric has one natural
//! scope (the issuing Site); adding labels is a follow-up if /
//! when the daemon goes multi-Site.

use core::fmt::Write;
use std::borrow::Cow;

use super::registry::{DisasterModeState, MetricsRegistry};

/// Render the registry's current state as a Prometheus text-format
/// 0.0.4 payload. Deterministic — the metric order + every newline
/// is stable so unit-test snapshots stay tight.
pub fn render(registry: &MetricsRegistry) -> String {
    let mut out = String::with_capacity(1024);

    // Counters — strictly-increasing, `_total` suffix per Prometheus
    // naming convention.
    write_counter(
        &mut out,
        "prudent_vc_issuance_total",
        "Total Member VCs issued by this Site.",
        registry.vc_issuance_total(),
    );
    write_counter(
        &mut out,
        "prudent_vc_revocation_total",
        "Total Member VCs revoked by this Site (status-list mutations).",
        registry.vc_revocation_total(),
    );
    write_counter(
        &mut out,
        "prudent_partition_events_total",
        "Total federation-partition signals observed (Rekor mirror unreachable, did:web 5xx, status-list provider failures).",
        registry.partition_events_total(),
    );
    write_counter(
        &mut out,
        "prudent_discovery_fetches_total",
        "Total X-Site Trust Bundle fetches attempted by the discovery engine.",
        registry.discovery_fetches_total(),
    );
    write_counter(
        &mut out,
        "prudent_snapshot_signings_total",
        "Total status snapshots signed by the SnapshotSigner.",
        registry.snapshot_signings_total(),
    );
    write_counter(
        &mut out,
        "prudent_metrics_scrape_errors_total",
        "Total scrape connections dropped due to infrastructure failure (read timeout, oversized request, write timeout, accept error). 4xx responses are not counted.",
        registry.scrape_errors_total(),
    );

    // Gauge — Disaster Mode state.
    write_gauge(
        &mut out,
        "prudent_disaster_mode_state",
        "Disaster Mode state (0=Normal, 1=Declared, 2=Resuming).",
        match registry.disaster_mode_state() {
            DisasterModeState::Normal => 0,
            DisasterModeState::Declared => 1,
            DisasterModeState::Resuming => 2,
        },
    );

    out
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    // `write!` to a `String` is infallible; the `Result` is from the
    // `Write` trait surface but the `String` impl can't actually fail.
    let _ = writeln!(out, "# HELP {name} {help}", help = escape_help(help));
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}

fn write_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}", help = escape_help(help));
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

/// Escape a HELP string per the Prometheus exposition format:
/// `\` → `\\` and `\n` → literal `\n`. Returns `Cow::Borrowed` when
/// the input is already escape-safe (the steady-state case for the
/// fixed HELP literals in [`render`]); allocates only when a future
/// HELP string contains characters that would produce invalid
/// Prometheus output.
fn escape_help(s: &str) -> Cow<'_, str> {
    if !s.contains(['\\', '\n']) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_registry_emits_all_metrics_at_zero() {
        let r = MetricsRegistry::new();
        let text = render(&r);
        // Every counter present with value 0.
        for name in [
            "prudent_vc_issuance_total",
            "prudent_vc_revocation_total",
            "prudent_partition_events_total",
            "prudent_discovery_fetches_total",
            "prudent_snapshot_signings_total",
            "prudent_metrics_scrape_errors_total",
        ] {
            assert!(
                text.contains(&format!("# TYPE {name} counter\n")),
                "missing TYPE line for {name}"
            );
            assert!(
                text.contains(&format!("{name} 0\n")),
                "missing zero-value sample for {name}"
            );
        }
        // Gauge present with value 0 (Normal).
        assert!(text.contains("# TYPE prudent_disaster_mode_state gauge\n"));
        assert!(text.contains("prudent_disaster_mode_state 0\n"));
    }

    #[test]
    fn increments_reflect_in_text() {
        let r = MetricsRegistry::new();
        for _ in 0..5 {
            r.inc_vc_issuance();
        }
        r.inc_partition_event();
        r.set_disaster_mode(DisasterModeState::Declared);
        let text = render(&r);
        assert!(text.contains("prudent_vc_issuance_total 5\n"));
        assert!(text.contains("prudent_partition_events_total 1\n"));
        assert!(text.contains("prudent_disaster_mode_state 1\n"));
    }

    #[test]
    fn render_is_deterministic() {
        // Two renders of the same registry produce byte-identical
        // strings. Locks in the metric ordering for test snapshots.
        let r = MetricsRegistry::new();
        r.inc_vc_issuance();
        r.set_disaster_mode(DisasterModeState::Resuming);
        assert_eq!(render(&r), render(&r));
    }

    #[test]
    fn every_metric_has_help_and_type_and_value_lines() {
        // Prometheus parsers require HELP + TYPE + at-least-one-sample
        // per metric. Confirm shape rather than relying on a snapshot
        // string.
        let r = MetricsRegistry::new();
        let text = render(&r);
        let lines: Vec<&str> = text.lines().collect();
        // 7 metrics × 3 lines (HELP + TYPE + value) = 21 lines minimum.
        assert!(
            lines.len() >= 21,
            "expected ≥ 21 lines, got {}",
            lines.len()
        );
        // No empty lines (Prometheus accepts them but our emitter
        // shouldn't produce any).
        for (i, line) in lines.iter().enumerate() {
            assert!(!line.is_empty(), "line {i} is empty in:\n{text}");
        }
    }

    #[test]
    fn escape_help_passes_through_safe_strings_without_alloc() {
        let s = "Total Member VCs issued by this Site.";
        match escape_help(s) {
            Cow::Borrowed(b) => assert_eq!(b, s),
            Cow::Owned(_) => panic!("safe string should not allocate"),
        }
    }

    #[test]
    fn escape_help_escapes_backslash_and_newline() {
        let s = "line one\nline two and a backslash: \\";
        let escaped = escape_help(s);
        assert_eq!(&*escaped, "line one\\nline two and a backslash: \\\\");
    }

    #[test]
    fn current_help_strings_are_all_escape_safe() {
        // Smoke test: render the current registry and assert no
        // raw `\` or `\n` literals appear in any HELP line. If a
        // future contributor adds a HELP string that needs escaping,
        // `escape_help` already handles it — this test just confirms
        // the steady state stays on the cheap `Cow::Borrowed` path.
        let r = MetricsRegistry::new();
        let text = render(&r);
        for line in text.lines().filter(|l| l.starts_with("# HELP ")) {
            assert!(
                !line.contains('\\'),
                "HELP line contains backslash (would need escape): {line}"
            );
        }
    }

    #[test]
    fn gauge_value_matches_every_disaster_mode_variant() {
        let r = MetricsRegistry::new();
        for (state, expected) in [
            (DisasterModeState::Normal, 0),
            (DisasterModeState::Declared, 1),
            (DisasterModeState::Resuming, 2),
        ] {
            r.set_disaster_mode(state);
            let text = render(&r);
            assert!(
                text.contains(&format!("prudent_disaster_mode_state {expected}\n")),
                "expected disaster_mode_state {expected} for {state:?}, got:\n{text}"
            );
        }
    }
}
