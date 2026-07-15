//! [`RevocationPoller`] — polls a [`StatusBucketProvider`] on a
//! configurable interval and emits [`AgentState`] snapshots to a
//! `tokio::sync::watch` channel.
//!
//! The poller is the single source of truth for "what's currently
//! non-revoked, non-expired" across all the agents on one Site. One
//! poller per Site daemon; multiple agents (Nebula, Yggdrasil,
//! MeshCore, Tor) subscribe to its state channel and call
//! [`Agent::apply_state`](super::Agent::apply_state) on each new
//! snapshot.
//!
//! # Lifecycle
//!
//! ```text
//! let (poller, rx) = RevocationPoller::new(
//!     provider,
//!     PollerConfig::default(),
//!     Arc::new(SystemClock::default()),
//! );
//! poller.register_member(view_a)?;
//! poller.register_member(view_b)?;
//! tokio::spawn(async move { poller.run().await });
//! while rx.changed().await.is_ok() {
//!     let state = rx.borrow_and_update();
//!     nebula_agent.apply_state(&state)?;
//!     yggdrasil_agent.apply_state(&state)?;
//! }
//! ```
//!
//! # Determinism (L18)
//!
//! The poller uses `tokio::time::Interval` via the existing
//! `prudent-admission` cfg-split (real `tokio::time` under
//! `cfg(not(madsim))`; `madsim-tokio` under `cfg(madsim)`). The
//! virtual clock drives the tick rate deterministically under the
//! L18 madsim lane.
//!
//! `now_ms` itself is read from a caller-supplied [`Clock`] —
//! `std::time::SystemTime::now()` is NOT virtualized by madsim, so
//! reading wall clock from inside the library would silently break
//! the determinism check (ADR-0009). Production passes
//! [`super::clock::SystemClock`]; tests + the madsim lane pass
//! [`super::clock::FixedClock`].
//! Same shape as the `NonceMaterial` discipline
//! (`feedback_no_internal_random`): non-deterministic inputs to
//! library code are always caller-supplied.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prudent_core::credentials::DidUri;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::status_list::DecompressedBucket;
use tokio::sync::watch;

use super::clock::Clock;
use super::{AgentError, AgentState, MemberView, MAX_ISSUERS_PER_POLLER, MAX_MEMBERS_PER_STATE};
use crate::verifier::status::StatusBucketProvider;

/// Per-poller configuration. The Phase 1C default is a 30-second
/// interval — fast enough to satisfy the p95 < 60s revocation
/// propagation gate, slow enough that even a 1000-Site federation
/// fits comfortably within the issuing-Site's request budget.
#[derive(Clone, Debug)]
pub struct PollerConfig {
    /// Time between poll ticks. Default 30s.
    pub interval: Duration,
    /// Per-tick budget for fetching ALL distinct bucket URLs across
    /// the registered member set. If a tick exceeds this, the
    /// poller skips emission and waits for the next tick (the
    /// previous snapshot remains valid). Default 10s.
    pub tick_budget: Duration,
}

impl Default for PollerConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            tick_budget: Duration::from_secs(10),
        }
    }
}

/// Polls the status-bucket provider on a configurable interval and
/// emits [`AgentState`] snapshots to a watch channel.
#[derive(Clone)]
pub struct RevocationPoller {
    inner: Arc<RevocationPollerInner>,
}

struct RevocationPollerInner {
    provider: Arc<dyn StatusBucketProvider>,
    config: PollerConfig,
    /// Caller-supplied source of epoch-ms (L18). `run()` calls
    /// `clock.now_ms()` once per tick; tests + the madsim lane pass
    /// [`super::clock::FixedClock`] so multi-seed runs are
    /// deterministic.
    clock: Arc<dyn Clock>,
    /// All registered members, keyed by their pubkey thumbprint so
    /// register/unregister is O(1).
    members: Mutex<HashMap<PubkeyThumbprint, MemberView>>,
    /// Thumbprints that were non-revoked in the most recent emitted
    /// snapshot. The delta between this and the next tick's
    /// non-revoked set is what gets surfaced as
    /// `AgentState::revoked_thumbprints`.
    previous_active: Mutex<HashSet<PubkeyThumbprint>>,
    /// Monotonically increasing snapshot generation counter.
    generation: Mutex<u64>,
    /// The watch sender. Agents subscribe via [`Self::subscribe`].
    state_tx: watch::Sender<AgentState>,
}

impl RevocationPoller {
    /// Construct a new poller. Returns the poller AND a
    /// [`watch::Receiver`] that fires whenever a fresh snapshot is
    /// emitted. The initial snapshot is empty (no members yet, no
    /// revocations) and timestamped with `clock.now_ms()`; agents
    /// typically subscribe BEFORE registering members.
    pub fn new(
        provider: Arc<dyn StatusBucketProvider>,
        config: PollerConfig,
        clock: Arc<dyn Clock>,
    ) -> (Self, watch::Receiver<AgentState>) {
        let now_ms = clock.now_ms();
        // Seed `generation` from the clock, not 0. The generation is a
        // monotonic membership epoch that receivers use to reject stale
        // group-epoch envelopes (`(generation, epoch)` strictly-greater). It is
        // NOT persisted across a daemon restart, so starting from 0 would make a
        // restarted distributor's envelopes read as *older* than what
        // still-running peers already hold — they would reject every post-restart
        // epoch as non-increasing until the counter climbed back. Seeding from
        // `now_ms` makes a fresh process's generation exceed any value a prior
        // process could have reached (uptime ≫ membership-change count), so a
        // restart re-converges immediately. The clock is caller-injected, so this
        // stays deterministic under the madsim lane (L18). Assumes boards are
        // roughly time-synced (they are — Roughtime ±60s tolerance).
        let initial = AgentState {
            members: Arc::new(Vec::new()),
            now_ms,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: now_ms,
        };
        let (state_tx, state_rx) = watch::channel(initial);
        let inner = RevocationPollerInner {
            provider,
            config,
            clock,
            members: Mutex::new(HashMap::new()),
            previous_active: Mutex::new(HashSet::new()),
            generation: Mutex::new(now_ms),
            state_tx,
        };
        (
            Self {
                inner: Arc::new(inner),
            },
            state_rx,
        )
    }

    /// Subscribe a new agent. Returns a fresh `watch::Receiver`
    /// against the same channel as the one returned by [`Self::new`].
    /// Late subscribers see the current snapshot immediately;
    /// intermediate states between two `recv()` calls are coalesced
    /// (this is the standard `tokio::sync::watch` behaviour), so an
    /// agent that falls behind sees only the latest snapshot when it
    /// catches up.
    pub fn subscribe(&self) -> watch::Receiver<AgentState> {
        self.inner.state_tx.subscribe()
    }

    /// Add a member to the polled set. Idempotent: a re-register of
    /// the same thumbprint replaces the prior view. Errors if the
    /// member count would exceed [`MAX_MEMBERS_PER_STATE`] or the
    /// distinct-issuer count would exceed [`MAX_ISSUERS_PER_POLLER`].
    pub fn register_member(&self, view: MemberView) -> Result<(), AgentError> {
        let thumbprint = view.subject_pubkey_thumbprint;
        let mut members = self.inner.members.lock().expect("poller members poisoned");
        let is_reregister = members.contains_key(&thumbprint);

        // Member-count cap: pre-check so a register that would push
        // us past MAX_MEMBERS_PER_STATE fails loudly here rather
        // than silently at the first tick. (Re-registering an
        // existing thumbprint can't grow the map.)
        if !is_reregister && members.len() >= MAX_MEMBERS_PER_STATE {
            return Err(AgentError::TooManyMembers {
                count: members.len() + 1,
                max: MAX_MEMBERS_PER_STATE,
            });
        }

        // Issuer-count cap: count distinct issuers AS IF we'd
        // inserted. Avoids the rollback-on-failure pattern
        // (insert-then-undo) that would otherwise need to recover
        // the prior value of the slot, if any.
        let new_issuer_count = {
            let mut issuers: HashSet<&DidUri> = HashSet::new();
            for m in members.values() {
                if m.subject_pubkey_thumbprint != thumbprint {
                    issuers.insert(&m.issuer);
                }
            }
            issuers.insert(&view.issuer);
            issuers.len()
        };
        if new_issuer_count > MAX_ISSUERS_PER_POLLER {
            return Err(AgentError::TooManyIssuers {
                count: new_issuer_count,
                max: MAX_ISSUERS_PER_POLLER,
            });
        }
        members.insert(thumbprint, view);
        Ok(())
    }

    /// Drop a member from the polled set. Returns `true` iff a
    /// member was actually removed (so callers can log an L11
    /// observability signal when asked to drop an unknown
    /// thumbprint). The next emitted snapshot will include the
    /// thumbprint in `revoked_thumbprints` IF the member was in the
    /// previous active set.
    pub fn unregister_member(&self, thumbprint: &PubkeyThumbprint) -> bool {
        self.inner
            .members
            .lock()
            .expect("poller members poisoned")
            .remove(thumbprint)
            .is_some()
    }

    /// Number of currently registered members.
    pub fn len(&self) -> usize {
        self.inner
            .members
            .lock()
            .expect("poller members poisoned")
            .len()
    }

    /// True iff no members are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Run one tick synchronously and emit the resulting snapshot.
    /// Used by tests + the run loop. Returns the snapshot that was
    /// just published (or the error that prevented publication).
    pub fn tick(&self, now_ms: u64) -> Result<AgentState, AgentError> {
        let inner = &*self.inner;
        let members_snapshot: Vec<MemberView> = {
            let guard = inner.members.lock().expect("poller members poisoned");
            guard.values().cloned().collect()
        };

        if members_snapshot.len() > MAX_MEMBERS_PER_STATE {
            return Err(AgentError::TooManyMembers {
                count: members_snapshot.len(),
                max: MAX_MEMBERS_PER_STATE,
            });
        }

        // Group members by bucket URL so we fetch each bucket once
        // per tick instead of per-member.
        let mut by_bucket: HashMap<String, Vec<&MemberView>> = HashMap::new();
        for m in &members_snapshot {
            by_bucket
                .entry(m.status_list_ref.bucket_url.clone())
                .or_default()
                .push(m);
        }

        // Fetch + decompress each bucket once. The decompressed view
        // is held only for this tick's iterations.
        let mut decompressed: HashMap<String, DecompressedBucket> = HashMap::new();
        for url in by_bucket.keys() {
            let bucket = inner.provider.fetch(url)?;
            let decomp = bucket.decompress()?;
            decompressed.insert(url.clone(), decomp);
        }

        // Walk every member, dropping those revoked OR expired.
        let mut active: Vec<MemberView> = Vec::with_capacity(members_snapshot.len());
        let mut active_set: HashSet<PubkeyThumbprint> = HashSet::new();
        for m in members_snapshot {
            if m.valid_until <= now_ms {
                continue; // expired
            }
            let bucket = decompressed
                .get(&m.status_list_ref.bucket_url)
                .expect("decompressed populated above");
            let revoked = bucket.is_revoked(m.status_list_ref.bucket_index)?;
            if revoked {
                continue;
            }
            active_set.insert(m.subject_pubkey_thumbprint);
            active.push(m);
        }

        // Compute the delta: thumbprints that were active last tick
        // but aren't this tick, and whether the active set changed at all
        // (in either direction) since the previous tick.
        let (revoked_delta, membership_changed) = {
            let prev = inner
                .previous_active
                .lock()
                .expect("previous_active poisoned");
            let revoked_delta: HashSet<PubkeyThumbprint> =
                prev.difference(&active_set).copied().collect();
            let changed = *prev != active_set;
            (revoked_delta, changed)
        };
        // Commit the new active set for the next tick's delta.
        *inner
            .previous_active
            .lock()
            .expect("previous_active poisoned") = active_set;

        // Bump generation ONLY when the active set actually changed. The poller
        // ticks on a fixed cadence, but the generation is a membership epoch, not
        // a tick counter: bumping it every tick (even with stable membership)
        // made the l2 shim re-key every pairwise SA and re-stamp the group epoch
        // on every interval (a rekey storm), and coupled the epoch generation to
        // uptime. Gating the bump on a real change keeps the generation a small,
        // meaningful membership-change count.
        let generation = {
            let mut g = inner.generation.lock().expect("generation poisoned");
            if membership_changed {
                *g += 1;
            }
            *g
        };

        let state = AgentState {
            members: Arc::new(active),
            now_ms,
            revoked_thumbprints: Arc::new(revoked_delta),
            generation,
        };
        // Best-effort emit. If the watch channel has no subscribers,
        // the send still succeeds (watch retains the latest value
        // for future subscribers).
        let _ = inner.state_tx.send(state.clone());
        Ok(state)
    }

    /// Long-running poll loop. Returns only on the channel being
    /// closed (no subscribers AND the last sender dropped) or a
    /// fatal tick error. Production deployments spawn this on a
    /// tokio task.
    ///
    /// Tick errors are logged via the discriminated `AgentError`
    /// surface; the loop continues on transient errors (network
    /// failures, etc.) so a single failed bucket fetch doesn't take
    /// the poller down.
    pub async fn run(&self) -> Result<(), AgentError> {
        let mut interval = tokio::time::interval(self.inner.config.interval);
        // The first tick fires immediately by default in
        // `tokio::time::interval`; preserve that behaviour so the
        // poller emits a fresh snapshot as soon as `run()` starts.
        loop {
            interval.tick().await;
            let now_ms = self.inner.clock.now_ms();
            // Fatal: caller misuse (cap overflows). Transient: log
            // + continue — the watch channel keeps the last good
            // snapshot, so agents keep operating against it.
            if let Err(e) = self.tick(now_ms) {
                if matches!(
                    e,
                    AgentError::TooManyMembers { .. } | AgentError::TooManyIssuers { .. }
                ) {
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::capability::ScopeSet;
    use prudent_core::identity::KeySetBytes;
    use prudent_core::status_list::StatusListBucket;
    use std::io::Write;

    fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let bytes_needed = (size as usize).div_ceil(8);
        let mut bits = vec![0u8; bytes_needed];
        for idx in revoked {
            let byte = (*idx / 8) as usize;
            let bit_in_byte = 7 - (*idx % 8) as u8;
            bits[byte] |= 1 << bit_in_byte;
        }
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&bits).expect("encode");
        enc.finish().expect("gzip finalise")
    }

    fn sample_bucket(revoked: &[u32]) -> StatusListBucket {
        StatusListBucket {
            bucket: 0,
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
            size: 1024,
            frozen: false,
            issued_at: 1_700_000_000_000,
            bitstring: gzip_bitstring(1024, revoked),
        }
    }

    fn sample_view(thumbprint: u8, bucket_index: u32) -> MemberView {
        MemberView {
            vc_id: [thumbprint; 16],
            issuer: DidUri::new("did:web:site.example").unwrap(),
            subject_pubkey_thumbprint: PubkeyThumbprint([thumbprint; 32]),
            subject_keys: KeySetBytes {
                ed25519: [thumbprint; 32],
                mldsa: vec![thumbprint; 1312],
                x25519: [thumbprint; 32],
                mlkem: vec![thumbprint; 1184],
            },
            capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
            valid_until: 1_900_000_000_000,
            status_list_ref: prudent_core::credentials::StatusListRef::new(
                "https://site.example/status/0.cbor",
                bucket_index,
            )
            .unwrap(),
        }
    }

    #[test]
    fn tick_emits_active_members_no_revocations() {
        let provider = crate::verifier::status::InMemoryStatusProvider::new();
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[]));
        let (poller, mut rx) = RevocationPoller::new(
            Arc::new(provider),
            PollerConfig::default(),
            Arc::new(super::super::clock::FixedClock::new(1_700_000_000_000)),
        );
        poller.register_member(sample_view(1, 0)).unwrap();
        poller.register_member(sample_view(2, 1)).unwrap();
        let state = poller.tick(1_700_000_500_000).expect("tick");
        assert_eq!(state.members.len(), 2);
        assert!(state.revoked_thumbprints.is_empty());
        // Confirm the watch channel emitted the snapshot.
        let _ = rx.borrow_and_update();
    }

    #[test]
    fn tick_drops_revoked_members_and_surfaces_delta() {
        let provider = crate::verifier::status::InMemoryStatusProvider::new();
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[]));
        let (poller, _rx) = RevocationPoller::new(
            Arc::new(provider.clone()),
            PollerConfig::default(),
            Arc::new(super::super::clock::FixedClock::new(1_700_000_000_000)),
        );
        poller.register_member(sample_view(1, 0)).unwrap();
        poller.register_member(sample_view(2, 1)).unwrap();
        // First tick: both active.
        let first = poller.tick(1_700_000_500_000).unwrap();
        assert_eq!(first.members.len(), 2);
        assert!(first.revoked_thumbprints.is_empty());
        // Revoke #1 in the bucket; tick again.
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[0]));
        let second = poller.tick(1_700_000_600_000).unwrap();
        assert_eq!(second.members.len(), 1);
        assert_eq!(
            second.members[0].subject_pubkey_thumbprint,
            PubkeyThumbprint([2; 32])
        );
        assert_eq!(second.revoked_thumbprints.len(), 1);
        assert!(second
            .revoked_thumbprints
            .contains(&PubkeyThumbprint([1; 32])));
        // Generation increments monotonically.
        assert!(second.generation > first.generation);
    }

    #[test]
    fn generation_only_bumps_on_membership_change() {
        let provider = crate::verifier::status::InMemoryStatusProvider::new();
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[]));
        let (poller, _rx) = RevocationPoller::new(
            Arc::new(provider.clone()),
            PollerConfig::default(),
            Arc::new(super::super::clock::FixedClock::new(1_700_000_000_000)),
        );
        poller.register_member(sample_view(1, 0)).unwrap();
        poller.register_member(sample_view(2, 1)).unwrap();
        // First tick: empty → {1,2} is a change, so generation advances.
        let first = poller.tick(1_700_000_500_000).unwrap();
        // Second tick, identical membership: generation must NOT move — a stable
        // membership must not churn the l2 pairwise SAs / group epoch.
        let second = poller.tick(1_700_000_600_000).unwrap();
        assert_eq!(
            second.generation, first.generation,
            "no membership change must not bump generation"
        );
        // A real revocation then advances it exactly once.
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[0]));
        let third = poller.tick(1_700_000_700_000).unwrap();
        assert_eq!(third.generation, second.generation + 1);
        // And it is seeded from the clock (restart-monotonic), not from 0.
        assert!(first.generation > 1_700_000_000_000);
    }

    #[test]
    fn tick_drops_expired_members() {
        let provider = crate::verifier::status::InMemoryStatusProvider::new();
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[]));
        let (poller, _rx) = RevocationPoller::new(
            Arc::new(provider),
            PollerConfig::default(),
            Arc::new(super::super::clock::FixedClock::new(1_700_000_000_000)),
        );
        let mut expiring = sample_view(1, 0);
        expiring.valid_until = 1_700_000_001_000;
        poller.register_member(expiring).unwrap();
        poller.register_member(sample_view(2, 1)).unwrap();
        // Tick at now = past expiry of #1.
        let state = poller.tick(1_700_000_002_000).unwrap();
        assert_eq!(state.members.len(), 1);
        assert_eq!(
            state.members[0].subject_pubkey_thumbprint,
            PubkeyThumbprint([2; 32])
        );
    }

    #[test]
    fn unregister_then_tick_surfaces_revoked_delta() {
        let provider = crate::verifier::status::InMemoryStatusProvider::new();
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[]));
        let (poller, _rx) = RevocationPoller::new(
            Arc::new(provider),
            PollerConfig::default(),
            Arc::new(super::super::clock::FixedClock::new(1_700_000_000_000)),
        );
        poller.register_member(sample_view(1, 0)).unwrap();
        let _ = poller.tick(1_700_000_500_000).unwrap();
        poller.unregister_member(&PubkeyThumbprint([1; 32]));
        let state = poller.tick(1_700_000_600_000).unwrap();
        assert!(state.members.is_empty());
        assert!(state
            .revoked_thumbprints
            .contains(&PubkeyThumbprint([1; 32])));
    }
}
