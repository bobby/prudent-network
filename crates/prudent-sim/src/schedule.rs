//! Time-scripted link events for the [`crate::fleet::Fleet`].
//!
//! A schedule is a `Vec<`[`LinkEvent`]`>`, each stamped with a delay
//! from schedule start. [`spawn_link_schedule`] spawns a tokio task
//! that applies each event on the runtime clock (virtualised under
//! `--cfg madsim`, so the firing order is deterministic at a fixed
//! seed). It mirrors the [`crate::churn`] driver's `Arc<Mutex<Fleet>>`
//! plumbing so the schedule task and the test body can both reach the
//! fleet.
//!
//! # When to use this vs. imperative break/heal
//!
//! Use a schedule for *concurrent* timed events — e.g. degrade a link
//! mid-run while another task polls convergence, or drive a disaster
//! partition while consumer agents react.
//!
//! For strictly-ordered partition→assert→heal→assert flows that must
//! observe fleet state *between* events, prefer driving
//! [`crate::fleet::Fleet::unwire_link`] / `wire_link` imperatively with
//! explicit `await` points: the schedule task runs concurrently with
//! the test body and would otherwise race the convergence poller.
//!
//! # Discipline
//!
//! - **L11** — each event's apply result is counted; the returned
//!   `applied` count lets the caller assert the whole schedule fired
//!   (a silently-dropped event is observable as a short count).
//! - **L18** — no internal randomness or wall-clock; events fire on the
//!   tokio/madsim virtual clock relative to spawn time.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::fleet::Fleet;
use crate::link::{LinkKind, LinkParams};
use crate::runner::TreeRunnerLike;
use crate::transport::FrameSize;
use prudent_core::PubkeyThumbprint;

/// One scheduled mutation to the link topology.
#[derive(Clone, Debug)]
pub struct LinkEvent {
    /// Delay from schedule start at which to apply this event.
    pub at: Duration,
    /// First endpoint. For a directional event this is the `from` side.
    pub a: PubkeyThumbprint,
    /// Second endpoint. For a directional event this is the `to` side.
    pub b: PubkeyThumbprint,
    /// What to do to the link.
    pub op: LinkOp,
    /// When `true`, apply to the `a → b` half only (asymmetric link).
    /// When `false`, apply bidirectionally.
    pub directional: bool,
}

impl LinkEvent {
    /// Bidirectional break (`unwire`) at `at`.
    pub fn break_at(at: Duration, a: PubkeyThumbprint, b: PubkeyThumbprint) -> Self {
        Self {
            at,
            a,
            b,
            op: LinkOp::Break,
            directional: false,
        }
    }

    /// Bidirectional restore at `at` using `kind`'s default params.
    pub fn restore_at(
        at: Duration,
        a: PubkeyThumbprint,
        b: PubkeyThumbprint,
        kind: LinkKind,
    ) -> Self {
        Self {
            at,
            a,
            b,
            op: LinkOp::Restore(kind),
            directional: false,
        }
    }

    /// Mark this event as applying to the `a → b` half only.
    pub fn directional(mut self) -> Self {
        self.directional = true;
        self
    }
}

/// The mutation a [`LinkEvent`] applies.
#[derive(Clone, Debug)]
pub enum LinkOp {
    /// Break the link (`unwire`).
    Break,
    /// (Re)establish the link with the given kind and its default params.
    Restore(LinkKind),
    /// (Re)establish the link with explicit (typically degraded) params —
    /// models a link that comes back lossier / slower / smaller-MTU.
    Degrade(LinkKind, LinkParams),
}

/// Spawn the schedule driver. Events are applied in ascending `at`
/// order (the driver sorts, so out-of-order input still fires
/// correctly); each fires by sleeping to its absolute time relative to
/// spawn. The join handle resolves to the number of successfully
/// applied events (L11: a short count signals an event whose endpoints
/// were unknown / self-linked).
pub fn spawn_link_schedule<R>(
    fleet: Arc<Mutex<Fleet<R>>>,
    mut events: Vec<LinkEvent>,
) -> JoinHandle<usize>
where
    R: TreeRunnerLike,
    R::Frame: FrameSize,
{
    tokio::spawn(async move {
        events.sort_by_key(|e| e.at);
        let start = tokio::time::Instant::now();
        let mut applied = 0usize;
        for ev in events {
            tokio::time::sleep_until(start + ev.at).await;
            let LinkEvent {
                a,
                b,
                op,
                directional,
                ..
            } = ev;
            let mut f = fleet.lock().await;
            let res = match op {
                LinkOp::Break => {
                    if directional {
                        f.unwire_link_directional(a, b).await
                    } else {
                        f.unwire_link(a, b).await
                    }
                }
                LinkOp::Restore(kind) => {
                    let params = kind.default_params();
                    apply_wire(&mut f, a, b, directional, kind, params).await
                }
                LinkOp::Degrade(kind, params) => {
                    apply_wire(&mut f, a, b, directional, kind, params).await
                }
            };
            if res.is_ok() {
                applied += 1;
            }
        }
        applied
    })
}

/// Wire one event's endpoints, honouring its `directional` flag.
async fn apply_wire<R>(
    fleet: &mut Fleet<R>,
    a: PubkeyThumbprint,
    b: PubkeyThumbprint,
    directional: bool,
    kind: LinkKind,
    params: LinkParams,
) -> Result<(), crate::fleet::FleetError>
where
    R: TreeRunnerLike,
    R::Frame: FrameSize,
{
    if directional {
        fleet.wire_link_directional(a, b, kind, params).await
    } else {
        fleet.wire_link_with_params(a, b, kind, params).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_event_constructors_set_fields() {
        let a = PubkeyThumbprint([1u8; 32]);
        let b = PubkeyThumbprint([2u8; 32]);
        let brk = LinkEvent::break_at(Duration::from_secs(1), a, b);
        assert!(matches!(brk.op, LinkOp::Break));
        assert!(!brk.directional);
        assert_eq!(brk.at, Duration::from_secs(1));

        let restore = LinkEvent::restore_at(Duration::from_secs(2), a, b, LinkKind::Ethernet);
        assert!(matches!(restore.op, LinkOp::Restore(LinkKind::Ethernet)));

        let one_way = LinkEvent::break_at(Duration::ZERO, a, b).directional();
        assert!(one_way.directional);
    }

    #[test]
    fn events_sort_by_fire_time() {
        let a = PubkeyThumbprint([1u8; 32]);
        let b = PubkeyThumbprint([2u8; 32]);
        let mut events = vec![
            LinkEvent::restore_at(Duration::from_secs(5), a, b, LinkKind::Ethernet),
            LinkEvent::break_at(Duration::from_secs(1), a, b),
        ];
        events.sort_by_key(|e| e.at);
        assert_eq!(events[0].at, Duration::from_secs(1));
        assert_eq!(events[1].at, Duration::from_secs(5));
    }
}
