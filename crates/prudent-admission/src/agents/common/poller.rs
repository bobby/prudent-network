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

use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prudent_core::credentials::DidUri;
use prudent_core::identity::PubkeyThumbprint;
use tokio::sync::watch;

use super::clock::Clock;
use super::{AgentError, AgentState, MemberView, MAX_ISSUERS_PER_POLLER, MAX_MEMBERS_PER_STATE};
use crate::verifier::status::{
    CheckedStatusBucket, StatusBucketProvider, StatusCheckError, StatusChecks,
};
use crate::verifier::{KnownStatusRef, KnownStatusReferences, VerifiedClaim};
use prudent_core::clock::{DecisionTime, DecisionTimeError, DecisionTimeSource};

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
    /// Caller-supplied point or interval source for status decisions.
    clock: DecisionTimeSource,
    /// All registered members, keyed by their pubkey thumbprint so
    /// register/unregister is O(1).
    members: Mutex<HashMap<PubkeyThumbprint, RegisteredMember>>,
    /// Thumbprints that were non-revoked in the most recent emitted
    /// snapshot. The delta between this and the next tick's
    /// non-revoked set is what gets surfaced as
    /// `AgentState::revoked_thumbprints`.
    publication: Mutex<Publication>,
    /// The watch sender. Agents subscribe via [`Self::subscribe`].
    state_tx: watch::Sender<AgentState>,
}

#[derive(Clone)]
struct RegisteredMember {
    view: MemberView,
    references: KnownStatusReferences,
}

/// Confirmed withdrawals from a poll that publishes no active member list.
#[derive(Debug, Default)]
pub struct ConfirmedWithdrawals {
    pub revoked: HashSet<PubkeyThumbprint>,
    pub unavailable_buckets: usize,
    pub invalid_references: usize,
    observed_at_ms: u64,
}

impl ConfirmedWithdrawals {
    /// Time at completion of the withdrawal poll, after the clock checks.
    pub fn observed_at_ms(&self) -> u64 {
        self.observed_at_ms
    }
}

/// Check previously verified devices' recorded status dependencies in one
/// scan. The result can only withdraw authority. An unavailable reference
/// does not suppress authenticated denials from another reference.
pub fn confirm_recorded_withdrawals(
    provider: &dyn StatusBucketProvider,
    targets: &[(PubkeyThumbprint, KnownStatusReferences)],
    time: DecisionTime,
) -> Result<ConfirmedWithdrawals, AgentError> {
    if targets.len() > MAX_MEMBERS_PER_STATE {
        return Err(AgentError::TooManyMembers {
            count: targets.len(),
            max: MAX_MEMBERS_PER_STATE,
        });
    }
    let mut outcome = scan_withdrawals(
        provider,
        targets
            .iter()
            .map(|(subject, references)| (*subject, references)),
        &time,
    )?;
    outcome.observed_at_ms = time.interval()?.latest_ms();
    Ok(outcome)
}

fn scan_withdrawals<'a>(
    provider: &dyn StatusBucketProvider,
    targets: impl Iterator<Item = (PubkeyThumbprint, &'a KnownStatusReferences)>,
    time: &DecisionTime,
) -> Result<ConfirmedWithdrawals, AgentError> {
    let mut outcome = ConfirmedWithdrawals::default();
    let mut buckets = HashMap::new();

    for (subject, references) in targets {
        for query in references.as_slice() {
            let identity = (
                &query.issuer,
                query.reference.bucket_url.as_str(),
                query.reference.bucket,
            );
            let observation = match buckets.entry(identity) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let value = match CheckedStatusBucket::fetch(
                        provider,
                        &query.issuer,
                        &query.reference,
                        time,
                        time.interval()?,
                        false,
                    ) {
                        Ok(bucket) => Some(bucket.into_withdrawals()),
                        Err(StatusCheckError::Time(
                            error @ DecisionTimeError::Regression { .. },
                        )) => {
                            return Err(error.into());
                        }
                        Err(_) => {
                            outcome.unavailable_buckets += 1;
                            provider
                                .retained_withdrawals(
                                    &query.issuer,
                                    &query.reference,
                                    time.interval()?.earliest_ms(),
                                )
                                .ok()
                                .flatten()
                        }
                    };
                    entry.insert(value)
                }
            };

            let Some(bucket) = observation else { continue };
            match bucket.has_revocation(query.reference.bucket_index) {
                Ok(true) => {
                    outcome.revoked.insert(subject);
                }
                Ok(false) => {}
                Err(_) => outcome.invalid_references += 1,
            }
        }
    }

    Ok(outcome)
}

struct Publication {
    active: HashSet<PubkeyThumbprint>,
    generation: u64,
    now_ms: u64,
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
        Self::with_time_source(provider, config, DecisionTimeSource::Point(clock))
    }

    /// Construct a poller using the selected authority clock.
    pub fn with_time_source(
        provider: Arc<dyn StatusBucketProvider>,
        config: PollerConfig,
        clock: DecisionTimeSource,
    ) -> (Self, watch::Receiver<AgentState>) {
        let now_ms = clock.sample().map_or(0, |now| now.earliest_ms());
        let initial = AgentState {
            members: Arc::new(Vec::new()),
            now_ms,
            revoked_thumbprints: Arc::new(HashSet::new()),
            generation: 0,
        };
        let (state_tx, state_rx) = watch::channel(initial);
        let inner = RevocationPollerInner {
            provider,
            config,
            clock,
            members: Mutex::new(HashMap::new()),
            publication: Mutex::new(Publication {
                active: HashSet::new(),
                generation: 0,
                now_ms,
            }),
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
        let references = KnownStatusReferences::new(vec![KnownStatusRef {
            issuer: view.issuer.clone(),
            reference: view.status_list_ref.clone(),
        }])?;
        self.register(RegisteredMember { view, references })
    }

    /// Register a verified membership with every status reference used to
    /// authorize it. Updates can withdraw the membership but cannot extend
    /// the decision's original deadline or grant new scopes.
    pub fn register_verified_member(&self, verified: &VerifiedClaim) -> Result<(), AgentError> {
        let view = MemberView::from_verified(verified);
        self.register(RegisteredMember {
            view,
            references: verified.status_references().clone(),
        })
    }

    fn register(&self, member: RegisteredMember) -> Result<(), AgentError> {
        let thumbprint = member.view.subject_pubkey_thumbprint;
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
        let new_issuer_count = members
            .iter()
            .filter(|(current, _)| **current != thumbprint)
            .map(|(_, member)| member)
            .chain(std::iter::once(&member))
            .flat_map(|member| member.references.as_slice())
            .map(|query| &query.issuer)
            .collect::<HashSet<&DidUri>>()
            .len();
        if new_issuer_count > MAX_ISSUERS_PER_POLLER {
            return Err(AgentError::TooManyIssuers {
                count: new_issuer_count,
                max: MAX_ISSUERS_PER_POLLER,
            });
        }
        members.insert(thumbprint, member);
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
    pub fn tick(&self, time: DecisionTime) -> Result<AgentState, AgentError> {
        let now_ms = time.interval()?.latest_ms();
        let inner = &*self.inner;
        let members_snapshot: Vec<RegisteredMember> = {
            let guard = inner.members.lock().expect("poller members poisoned");
            guard.values().cloned().collect()
        };

        if members_snapshot.len() > MAX_MEMBERS_PER_STATE {
            return Err(AgentError::TooManyMembers {
                count: members_snapshot.len(),
                max: MAX_MEMBERS_PER_STATE,
            });
        }

        // One fetch/inflation per URL, with issuer and number rebound for every
        // member. All checks finish before committing any poller state (#57).
        let mut statuses = StatusChecks::new(inner.provider.as_ref(), time.clone());
        let mut active: Vec<MemberView> = Vec::with_capacity(members_snapshot.len());
        for member in members_snapshot {
            // Finish checking all references even after an inactive result.
            // A failed fetch still prevents publication under the #57 policy.
            let mut revoked = false;
            for query in member.references.as_slice() {
                let bucket = statuses
                    .bucket(&query.issuer, &query.reference)
                    .map_err(|error| match error {
                        StatusCheckError::Time(error) => AgentError::DecisionTime(error),
                        StatusCheckError::Fetch(error) => AgentError::StatusFetch(error),
                        StatusCheckError::Bucket(error) => AgentError::StatusBitstring(error),
                    })?;
                if member.view.valid_until > now_ms {
                    revoked |= bucket.is_revoked(query.reference.bucket_index)?;
                }
            }
            if !revoked && member.view.valid_until > now_ms {
                active.push(member.view);
            }
        }

        // The commit lock serializes generation, final time and publication.
        // It is held only after source I/O and bounded status processing.
        let mut publication = inner
            .publication
            .lock()
            .map_err(|_| AgentError::PollerStateUnavailable)?;
        let end = time
            .check_interval_until(statuses.valid_until())?
            .latest_ms();
        if end < publication.now_ms {
            return Err(DecisionTimeError::Regression {
                now: end,
                last: publication.now_ms,
            }
            .into());
        }
        active.retain(|member| member.valid_until > end);
        let active_set: HashSet<PubkeyThumbprint> = active
            .iter()
            .map(|member| member.subject_pubkey_thumbprint)
            .collect();
        let revoked_delta: HashSet<PubkeyThumbprint> = publication
            .active
            .difference(&active_set)
            .copied()
            .collect();
        let generation = publication
            .generation
            .checked_add(1)
            .ok_or(AgentError::GenerationExhausted)?;
        let state = AgentState {
            members: Arc::new(active),
            now_ms: end,
            revoked_thumbprints: Arc::new(revoked_delta),
            generation,
        };
        publication.active = active_set;
        publication.generation = generation;
        publication.now_ms = end;
        // send_replace also retains the latest state when no receiver exists.
        inner.state_tx.send_replace(state.clone());
        Ok(state)
    }

    /// Check registered status references for confirmed revocations. Source
    /// failure is scoped to the unavailable bucket. A caller may withdraw
    /// existing use from this outcome but must not treat it as new authority.
    pub fn confirmed_withdrawals(
        &self,
        time: DecisionTime,
    ) -> Result<ConfirmedWithdrawals, AgentError> {
        let inner = &*self.inner;
        let members: Vec<_> = inner
            .members
            .lock()
            .map_err(|_| AgentError::PollerStateUnavailable)?
            .values()
            .cloned()
            .collect();
        let mut outcome = scan_withdrawals(
            inner.provider.as_ref(),
            members
                .iter()
                .map(|member| (member.view.subject_pubkey_thumbprint, &member.references)),
            &time,
        )?;
        let mut publication = inner
            .publication
            .lock()
            .map_err(|_| AgentError::PollerStateUnavailable)?;
        let end = time.interval()?.latest_ms();
        if end < publication.now_ms {
            return Err(DecisionTimeError::Regression {
                now: end,
                last: publication.now_ms,
            }
            .into());
        }
        publication.now_ms = end;
        outcome.observed_at_ms = end;
        Ok(outcome)
    }

    /// Dispatch blocking status/durability I/O off production async workers.
    /// The deterministic lane executes the identical memory policy inline.
    pub async fn tick_async(&self, time: DecisionTime) -> Result<AgentState, AgentError> {
        #[cfg(not(madsim))]
        {
            let poller = self.clone();
            tokio::task::spawn_blocking(move || poller.tick(time))
                .await
                .map_err(|error| {
                    if error.is_panic() {
                        AgentError::WorkerPanicked
                    } else {
                        AgentError::WorkerCancelled
                    }
                })?
        }
        #[cfg(madsim)]
        {
            self.tick(time)
        }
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
            let time = self.inner.clock.decision();
            // Fatal: caller misuse (cap overflows). Transient: log
            // + continue — the watch channel keeps the last good
            // snapshot, so agents keep operating against it.
            if let Err(e) = self.tick_async(time).await {
                if matches!(
                    e,
                    AgentError::TooManyMembers { .. }
                        | AgentError::TooManyIssuers { .. }
                        | AgentError::WorkerPanicked
                        | AgentError::WorkerCancelled
                        | AgentError::PollerStateUnavailable
                        | AgentError::GenerationExhausted
                ) {
                    return Err(e);
                }
                tracing::warn!(error=%e,"revocation poll rejected; previous snapshot retained");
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
            bucket_url: "https://site.example/status/0.cbor".to_string(),
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
            size: 1024,
            frozen: false,
            issued_at: 1_700_000_000_000,
            valid_until: (1_700_000_000_000) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: 0,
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
                0,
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
        let state = poller
            .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
            .expect("tick");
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
        let first = poller
            .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
            .unwrap();
        assert_eq!(first.members.len(), 2);
        assert!(first.revoked_thumbprints.is_empty());
        // Revoke #1 in the bucket; tick again.
        provider.insert("https://site.example/status/0.cbor", sample_bucket(&[0]));
        let second = poller
            .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
            .unwrap();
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
    fn confirmed_withdrawals_preserve_denial_across_unavailable_buckets() {
        const HEALTHY: &str = "https://site.example/status/0.cbor";
        const SIBLING: &str = "https://site.example/sibling/0.cbor";
        let provider = crate::verifier::status::InMemoryStatusProvider::new();
        provider.insert(HEALTHY, sample_bucket(&[]));
        let mut sibling_bucket = sample_bucket(&[]);
        sibling_bucket.bucket_url = SIBLING.into();
        provider.insert(SIBLING, sibling_bucket);
        let clock = Arc::new(super::super::clock::FixedClock::new(1_700_000_000_000));
        let (poller, mut watcher) = RevocationPoller::new(
            Arc::new(provider.clone()),
            PollerConfig::default(),
            clock.clone(),
        );

        poller.register_member(sample_view(1, 0)).unwrap();
        for member in [2, 3] {
            let mut on_sibling = sample_view(member, 1);
            on_sibling.status_list_ref.bucket_url = SIBLING.into();
            poller.register_member(on_sibling).unwrap();
        }
        let first = poller.tick(clock.decision()).unwrap();
        assert_eq!(first.members.len(), 3);
        assert!(first.revoked_thumbprints.is_empty());
        assert_eq!(watcher.borrow_and_update().generation, first.generation);

        let sibling_bucket = provider.remove(SIBLING).unwrap();
        provider.insert(HEALTHY, sample_bucket(&[0]));
        clock.set(first.now_ms + 1);
        let expected_revoked = HashSet::from([PubkeyThumbprint([1; 32])]);
        let outcome = poller.confirmed_withdrawals(clock.decision()).unwrap();
        assert_eq!(outcome.revoked, expected_revoked);
        assert_eq!(outcome.unavailable_buckets, 1);
        assert_eq!(outcome.invalid_references, 0);

        assert!(matches!(
            poller.tick(clock.decision()),
            Err(AgentError::StatusFetch(_))
        ));
        assert!(!watcher.has_changed().unwrap());
        {
            let retained = watcher.borrow();
            assert_eq!(retained.generation, first.generation);
            assert_eq!(retained.now_ms, first.now_ms);
            assert!(Arc::ptr_eq(&retained.members, &first.members));
            assert!(retained.revoked_thumbprints.is_empty());
        }

        let invalid = sample_view(4, 1024);
        let invalid_subject = invalid.subject_pubkey_thumbprint;
        poller.register_member(invalid).unwrap();
        #[derive(Debug)]
        struct BoundedTime(prudent_core::clock::TimeInterval);
        impl prudent_core::clock::IntervalClock for BoundedTime {
            fn checked_interval(
                &self,
            ) -> Result<prudent_core::clock::TimeInterval, DecisionTimeError> {
                Ok(self.0)
            }
        }
        let interval =
            prudent_core::clock::TimeInterval::new(first.now_ms + 1, first.now_ms + 2).unwrap();
        let outcome = poller
            .confirmed_withdrawals(
                DecisionTimeSource::Interval(Arc::new(BoundedTime(interval))).decision(),
            )
            .unwrap();
        assert_eq!(outcome.observed_at_ms, interval.latest_ms());
        assert_eq!(outcome.revoked, expected_revoked);
        assert_eq!(outcome.unavailable_buckets, 1);
        assert_eq!(outcome.invalid_references, 1);
        assert!(!watcher.has_changed().unwrap());

        assert!(poller.unregister_member(&invalid_subject));
        provider.insert(SIBLING, sibling_bucket);
        clock.set(first.now_ms + 2);
        let recovered = poller.tick(clock.decision()).unwrap();
        assert_eq!(recovered.generation, first.generation + 1);
        assert_eq!(recovered.members.len(), 2);
        assert_eq!(*recovered.revoked_thumbprints, expected_revoked);
        assert_eq!(watcher.borrow_and_update().generation, recovered.generation);
    }

    #[test]
    fn expired_authenticated_observation_can_only_withdraw() {
        use crate::verifier::{InMemoryRawStatusProvider, SignedStatusProvider, StatusHistory};
        use prudent_core::codec::{cose_sign1::Ed25519Envelope, CosePurpose};
        use prudent_core::status_list::StatusListBucketError;

        let mut bucket = sample_bucket(&[0]);
        bucket.valid_until = bucket.issued_at + 1;
        let key = ed25519_dalek::SigningKey::from_bytes(&[0xa1; 32]);
        let envelope = Ed25519Envelope::sign(
            bucket.encode_payload().to_vec(),
            CosePurpose::StatusBucket,
            &key,
        )
        .unwrap();
        let raw = InMemoryRawStatusProvider::new();
        raw.insert(&bucket.bucket_url, envelope);
        let provider = SignedStatusProvider::new(
            raw,
            StatusHistory::in_memory(HashMap::from([(
                bucket.issuer_did.clone(),
                key.verifying_key(),
            )])),
        );
        let revoked = sample_view(1, 0);
        provider
            .fetch(&revoked.issuer, &revoked.status_list_ref, bucket.issued_at)
            .unwrap();

        let clock = Arc::new(super::super::clock::FixedClock::new(bucket.valid_until));
        let (poller, watcher) =
            RevocationPoller::new(Arc::new(provider), PollerConfig::default(), clock.clone());
        poller.register_member(revoked).unwrap();
        poller.register_member(sample_view(2, 1)).unwrap();

        let outcome = poller.confirmed_withdrawals(clock.decision()).unwrap();
        assert_eq!(outcome.revoked, HashSet::from([PubkeyThumbprint([1; 32])]));
        assert_eq!(outcome.unavailable_buckets, 1);
        assert_eq!(outcome.invalid_references, 0);
        assert!(matches!(
            poller.tick(clock.decision()),
            Err(AgentError::StatusBitstring(
                StatusListBucketError::Expired { .. }
            ))
        ));
        assert_eq!(watcher.borrow().generation, 0);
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
        let state = poller
            .tick(prudent_core::clock::FixedClock::new(1_700_000_002_000).decision())
            .unwrap();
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
        let _ = poller
            .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
            .unwrap();
        poller.unregister_member(&PubkeyThumbprint([1; 32]));
        let state = poller
            .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
            .unwrap();
        assert!(state.members.is_empty());
        assert!(state
            .revoked_thumbprints
            .contains(&PubkeyThumbprint([1; 32])));
    }
}
