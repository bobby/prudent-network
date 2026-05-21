//! Push/pull X-Site TC chain discovery engine (Phase 1D.3 / ADR-0034).
//!
//! Given a target Site DID + a set of trusted-root Sites + a
//! [`BundleFetcher`], walk the federation graph by following each
//! TC's `issuer → subject` edge and return a chain that
//! [`crate::verifier::chain::walk_chain`] can validate.
//!
//! # Algorithm
//!
//! Breadth-first search rooted at every supplied
//! [`TrustedRoot`]. Each BFS step:
//!
//! 1. Pop the next `(current_did, path)` frontier entry.
//! 2. Bail-out if `current_did` is already visited (prevents cycles
//!    and re-fetching the same Site through multiple BFS branches).
//! 3. Bail-out if `path.len() >= MAX_CHAIN_HOPS` (depth bound mirrors
//!    `verifier::chain::MAX_CHAIN_HOPS`).
//! 4. Bail-out if `fetched >= MAX_DISCOVERY_FETCHES` with a
//!    discriminated `FetchBudgetExhausted` error (defends against
//!    a federation graph deliberately structured to consume
//!    unbounded BFS cycles).
//! 5. Fetch the bundle for `current_did`. Unreachable Sites (fetcher
//!    error) are skipped; the BFS continues through other branches.
//! 6. For each TC in the fetched bundle:
//!    - Decode the envelope + the typed TC. Decode failures
//!      increment the malformed counter and continue.
//!    - Drop TCs where `tc.issuer != current_did` (bundle hygiene —
//!      a Site can't legitimately publish someone else's TC in its
//!      own bundle).
//!    - Drop temporally-invalid TCs (`now_ms` outside
//!      `[valid_from, valid_until]`). Pre-filtering saves
//!      `walk_chain` cycles on chains it would reject anyway.
//!    - Append `ChainLink::new(envelope)` to the path. If
//!      `tc.subject == target_did`, return the path. Otherwise
//!      enqueue `(tc.subject, new_path)`.
//!
//! # Termination
//!
//! - On success: returns `Ok(Vec<ChainLink>)` ready for
//!   `walk_chain`.
//! - On exhaustion: `Err(DiscoveryError::TargetUnreachable)` if no
//!   chain was found and no malformed entries were seen;
//!   `MalformedBundleEntry` if at least one decode failed (so
//!   operators can see when a Site is publishing broken bundles).
//! - On fetch-budget overrun: `Err(FetchBudgetExhausted)`.
//!
//! # Trivial case
//!
//! If `target_did` is itself a trusted root, returns `Ok(vec![])`
//! (no chain needed; the verifier already has the target's keys).
//! Callers handle this by skipping `walk_chain` for empty chains.

use std::collections::{HashSet, VecDeque};

use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, XSiteTC};

use super::error::DiscoveryError;
use super::fetcher::BundleFetcher;
use crate::verifier::chain::{ChainLink, TrustedRoot, MAX_CHAIN_HOPS};

/// BFS fetch budget. 64 bundle fetches is enough for any practical
/// federation topology (typical federations are < 8 Sites; 64 leaves
/// room for branchy graphs); larger budgets invite DoS via
/// adversarial federation declarations.
pub const MAX_DISCOVERY_FETCHES: usize = 64;

/// Discover a chain of X-Site TC links connecting any supplied
/// trusted root to the target Site DID.
///
/// `now_ms` is epoch milliseconds; temporally-invalid TCs are
/// pre-filtered to save `walk_chain` cycles.
///
/// Returns an empty `Vec` if the target IS one of the trusted roots
/// (no chain needed). Otherwise returns a chain ready for
/// `walk_chain` — the first link's issuer is one of the trusted
/// roots, and the last link's subject is the target DID.
pub async fn discover_chain<F: BundleFetcher>(
    target_did: &DidUri,
    trusted_roots: &[TrustedRoot],
    fetcher: &F,
    now_ms: u64,
) -> Result<Vec<ChainLink>, DiscoveryError> {
    // Trivial case: target is itself a trusted root.
    if trusted_roots.iter().any(|r| &r.site == target_did) {
        return Ok(Vec::new());
    }

    let mut visited: HashSet<DidUri> = HashSet::new();
    let mut queue: VecDeque<(DidUri, Vec<ChainLink>)> = trusted_roots
        .iter()
        .map(|r| (r.site.clone(), Vec::new()))
        .collect();
    let mut fetched: usize = 0;
    let mut malformed: usize = 0;
    let mut depth_pruned: usize = 0;

    while let Some((current, path)) = queue.pop_front() {
        if !visited.insert(current.clone()) {
            // Already explored from a different BFS branch.
            continue;
        }

        // Depth bound: don't fetch from a Site that's already at the
        // chain-hop cap — any TC it issues would push past
        // MAX_CHAIN_HOPS. Count the prune so we can distinguish
        // "graph extends past our cap" from "target unreachable" at
        // BFS termination (L11).
        if path.len() >= MAX_CHAIN_HOPS {
            depth_pruned += 1;
            continue;
        }

        if fetched >= MAX_DISCOVERY_FETCHES {
            return Err(DiscoveryError::FetchBudgetExhausted {
                fetched,
                max: MAX_DISCOVERY_FETCHES,
            });
        }
        fetched += 1;

        let bundle = match fetcher.fetch(&current).await {
            Ok(b) => b,
            Err(_) => {
                // Site unreachable / not in fetcher; BFS continues
                // through other branches.
                continue;
            }
        };

        for tc_bytes in &bundle.tcs {
            let envelope = match HybridEnvelope44::decode(tc_bytes) {
                Ok(e) => e,
                Err(_) => {
                    malformed += 1;
                    continue;
                }
            };
            let tc = match XSiteTC::decode_from_envelope(&envelope) {
                Ok(t) => t,
                Err(_) => {
                    malformed += 1;
                    continue;
                }
            };

            // Bundle hygiene: a Site's bundle MUST only contain TCs
            // it issued. A Site publishing someone else's TC in its
            // own bundle is malformed; ignore.
            if tc.issuer != current {
                continue;
            }

            // Temporal pre-filter.
            if now_ms < tc.valid_from || now_ms > tc.valid_until {
                continue;
            }

            let mut new_path = path.clone();
            new_path.push(ChainLink::new(envelope));

            if &tc.subject == target_did {
                return Ok(new_path);
            }

            // Enqueue-time depth prune: if extending would put the
            // next BFS pop at the cap (where its outbound edges
            // would all push past MAX_CHAIN_HOPS), don't enqueue.
            // This is the actual prune site — the pop-time check at
            // the top of the BFS loop is defense-in-depth that fires
            // only if a trusted-root entry's initial path somehow
            // already exceeds the cap (it can't today, but the
            // check is cheap and keeps the invariant locked).
            if new_path.len() < MAX_CHAIN_HOPS {
                queue.push_back((tc.subject, new_path));
            } else {
                depth_pruned += 1;
            }
        }
    }

    // Termination discrimination, priority-ordered for L11:
    //   1. malformed > 0   → "graph is broken" (operator should
    //      investigate Sites publishing bad bundles)
    //   2. depth_pruned > 0 → "federation diameter exceeds our cap"
    //      (graph extends past MAX_CHAIN_HOPS; operator may need to
    //      raise the cap or rethink topology)
    //   3. otherwise        → "target genuinely unreachable" (no
    //      edges back to it)
    if malformed > 0 {
        Err(DiscoveryError::MalformedBundleEntry {
            target: target_did.clone(),
            malformed,
        })
    } else if depth_pruned > 0 {
        Err(DiscoveryError::ChainTooDeep {
            target: target_did.clone(),
            pruned: depth_pruned,
            max: MAX_CHAIN_HOPS,
        })
    } else {
        Err(DiscoveryError::TargetUnreachable {
            target: target_did.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::fetcher::InMemoryBundleFetcher;
    use crate::issuer::x_site_tc::{build_x_site_tc, XSiteTCIssuanceInput};
    use crate::verifier::chain::walk_chain;
    use prudent_core::capability::ScopeSet;
    use prudent_core::credentials::{InclusionProof, StatusListRef, SthRef, XSiteTrustBundle};
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle};

    const T0: u64 = 1_700_000_000_000;
    const TWO_YEARS_MS: u64 = 2 * 365 * 24 * 60 * 60 * 1000;

    fn locked_proof() -> InclusionProof {
        InclusionProof {
            log_id: [0x55; 32],
            log_index: 1,
            merkle_path: vec![[0xAA; 32]],
            sth_ref: SthRef {
                tree_size: 2,
                root_hash: [0x66; 32],
                timestamp: T0,
                sig: vec![0x77; 64],
            },
        }
    }

    /// Issue a TC `issuer_did` recognising `subject_did` with the
    /// supplied scope. Returns the canonical envelope bytes.
    #[allow(clippy::too_many_arguments)]
    fn mint_tc_bytes(
        issuer_did: &str,
        subject_did: &str,
        issuer_secrets: &SecretKeyBundle,
        subject_keys: KeySetBytes,
        scopes: &[&str],
        parent_scope: ScopeSet,
        valid_from: u64,
        valid_until: u64,
    ) -> Vec<u8> {
        let input = XSiteTCIssuanceInput {
            tc_id: [0xC0; 16],
            issuer_did: DidUri::new(issuer_did).unwrap(),
            subject_did: DidUri::new(subject_did).unwrap(),
            subject_root_pubkeys: subject_keys,
            recognised_capabilities: ScopeSet::from_strings(scopes.iter().copied()).unwrap(),
            issuer_parent_caps: parent_scope,
            valid_from,
            valid_until,
            status_list_ref: StatusListRef::new("https://x.example/tc-status/0.cbor", 0).unwrap(),
            transparency_proof: locked_proof(),
        };
        let issued = build_x_site_tc(input, issuer_secrets).expect("issue TC");
        issued.envelope.encode().expect("encode envelope")
    }

    fn site_with_seed(
        seed: u8,
    ) -> (
        prudent_core::identity::KeySetTyped,
        SecretKeyBundle,
        KeySetBytes,
    ) {
        let (typed, secrets) = derive_keyset_from_seed([seed; 32]);
        let bytes: KeySetBytes = (&typed).into();
        (typed, secrets, bytes)
    }

    fn parent_caps() -> ScopeSet {
        ScopeSet::from_strings(["mesh.peer", "admission.member", "transparency.audit"]).unwrap()
    }

    #[tokio::test]
    async fn happy_path_3_site_federation_returns_walkable_chain() {
        // Federation graph: A → B → C. Target = C, trusted root = A.
        let (a_ks, a_sks, _) = site_with_seed(0xA0);
        let (_b_ks, b_sks, b_bytes) = site_with_seed(0xB0);
        let (_c_ks, _c_sks, c_bytes) = site_with_seed(0xC0);

        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_b = DidUri::new("did:web:b.example").unwrap();
        let did_c = DidUri::new("did:web:c.example").unwrap();

        // A's bundle: A recognises B.
        let a_to_b = mint_tc_bytes(
            "did:web:a.example",
            "did:web:b.example",
            &a_sks,
            b_bytes.clone(),
            &["mesh.peer", "admission.member"],
            parent_caps(),
            T0,
            T0 + TWO_YEARS_MS,
        );
        // B's bundle: B recognises C.
        let b_to_c = mint_tc_bytes(
            "did:web:b.example",
            "did:web:c.example",
            &b_sks,
            c_bytes.clone(),
            &["mesh.peer"],
            ScopeSet::from_strings(["mesh.peer", "admission.member"]).unwrap(),
            T0,
            T0 + TWO_YEARS_MS,
        );

        let fetcher = InMemoryBundleFetcher::new();
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![a_to_b],
                published_at: T0,
            },
        );
        fetcher.insert(
            did_b.clone(),
            XSiteTrustBundle {
                issuer: did_b.clone(),
                tcs: vec![b_to_c],
                published_at: T0,
            },
        );

        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];

        let chain = discover_chain(&did_c, &trusted, &fetcher, T0 + 1000)
            .await
            .expect("discovery succeeds");
        assert_eq!(chain.len(), 2, "A → B → C is 2 hops");

        // The walker accepts the discovered chain.
        let outcome = walk_chain(&chain, &trusted, T0 + 1000).expect("walk_chain accepts");
        assert_eq!(outcome.issuer, did_c);
        // Effective scope is the intersection along the chain.
        assert_eq!(outcome.effective_capabilities.len(), 1);

        // Fetched A's + B's bundles. C wasn't fetched (we matched
        // its DID on the subject side of B's TC).
        assert_eq!(fetcher.fetch_count(), 2);
    }

    #[tokio::test]
    async fn target_is_trusted_root_returns_empty_chain() {
        let (a_ks, _a_sks, _) = site_with_seed(0xA0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let fetcher = InMemoryBundleFetcher::new();
        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];
        let chain = discover_chain(&did_a, &trusted, &fetcher, T0)
            .await
            .expect("trivial case");
        assert!(chain.is_empty());
        assert_eq!(fetcher.fetch_count(), 0, "no fetch needed");
    }

    #[tokio::test]
    async fn unreachable_target_returns_target_unreachable() {
        // A's bundle has nothing pointing toward the unrelated
        // target.
        let (a_ks, a_sks, _) = site_with_seed(0xA0);
        let (_b_ks, _, b_bytes) = site_with_seed(0xB0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_b = DidUri::new("did:web:b.example").unwrap();
        let did_unrelated = DidUri::new("did:web:unrelated.example").unwrap();

        let a_to_b = mint_tc_bytes(
            "did:web:a.example",
            "did:web:b.example",
            &a_sks,
            b_bytes,
            &["mesh.peer"],
            parent_caps(),
            T0,
            T0 + TWO_YEARS_MS,
        );
        let fetcher = InMemoryBundleFetcher::new();
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![a_to_b],
                published_at: T0,
            },
        );
        // B publishes an empty bundle.
        fetcher.insert(
            did_b.clone(),
            XSiteTrustBundle {
                issuer: did_b.clone(),
                tcs: vec![],
                published_at: T0,
            },
        );

        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];

        let err = discover_chain(&did_unrelated, &trusted, &fetcher, T0 + 1000)
            .await
            .expect_err("must report unreachable");
        assert!(
            matches!(err, DiscoveryError::TargetUnreachable { ref target } if target == &did_unrelated),
            "expected TargetUnreachable, got {err:?}"
        );
    }

    #[tokio::test]
    async fn expired_tcs_are_filtered_at_discovery() {
        // A recognises B but the TC is expired. Target = B.
        let (a_ks, a_sks, _) = site_with_seed(0xA0);
        let (_b_ks, _, b_bytes) = site_with_seed(0xB0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_b = DidUri::new("did:web:b.example").unwrap();

        let expired = mint_tc_bytes(
            "did:web:a.example",
            "did:web:b.example",
            &a_sks,
            b_bytes,
            &["mesh.peer"],
            parent_caps(),
            T0 - TWO_YEARS_MS,
            T0 - 1, // strictly before "now"
        );
        let fetcher = InMemoryBundleFetcher::new();
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![expired],
                published_at: T0,
            },
        );
        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];
        let err = discover_chain(&did_b, &trusted, &fetcher, T0)
            .await
            .expect_err("expired filtered → unreachable");
        assert!(matches!(err, DiscoveryError::TargetUnreachable { .. }));
    }

    #[tokio::test]
    async fn fetch_budget_exhausted_rejects() {
        // Build a synthetic "linear federation" of 70 sites that
        // none of which reach the target. BFS will exhaust the
        // fetch budget at MAX_DISCOVERY_FETCHES = 64.
        let (a_ks, _a_sks, _) = site_with_seed(0x10);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let target = DidUri::new("did:web:unreachable.example").unwrap();

        let fetcher = InMemoryBundleFetcher::new();
        // Seed each site with a bundle whose TCs all chain to a
        // unique next-site, forming a linear A → S1 → S2 → … → S69
        // graph. Using minted TCs would be ~70 ML-DSA-44 signs
        // which we want to avoid; we abuse the bundle hygiene rule
        // by registering bundles with empty `tcs` so the BFS
        // visits each Site but finds no edges. With empty bundles
        // BFS terminates after fetching every visited Site — which
        // is only the trusted root (no outbound edges anywhere).
        //
        // To actually trigger FetchBudgetExhausted we need 65+
        // distinct edges to enqueue. Build a star graph from A:
        // A's bundle issues 70 TCs each recognising a distinct
        // subject (S1..S70), but none of those Sites are
        // registered in the fetcher (so each fetch fails). The
        // BFS enqueues 70 subjects, fetches the first 64, then
        // hits the budget.
        let mut tcs: Vec<Vec<u8>> = Vec::new();
        // Use a single shared subject keyset to avoid 70 distinct
        // signs; bundle decode + TC decode + temporal check pass
        // before the BFS even tries to enqueue the next layer.
        let (_, a_sks, shared_bytes) = site_with_seed(0xE0);
        // Cap each bundle at MAX_TCS_PER_BUNDLE=64 — we need >64
        // edges from a single seed Site to exceed the fetch budget
        // when each subject DID is unique. With 64 edges per bundle
        // and unreachable subjects, BFS:
        //   - fetches A (1 fetch) → enqueues 64 subjects
        //   - tries to fetch each subject (fails, doesn't count
        //     against fetched budget because... wait, actually it
        //     DOES count: line `fetched += 1` runs before the
        //     fetcher call).
        // So 1 + 63 = 64 fetches, then the 65th attempt triggers
        // the budget guard. We want > 64, so we cap fetches at the
        // first 64 fail and then we hit the guard on the 65th.
        for i in 0..64 {
            tcs.push(mint_tc_bytes(
                "did:web:a.example",
                &format!("did:web:unreachable-{i}.example"),
                &a_sks,
                shared_bytes.clone(),
                &["mesh.peer"],
                parent_caps(),
                T0,
                T0 + TWO_YEARS_MS,
            ));
        }
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs,
                published_at: T0,
            },
        );

        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];
        let err = discover_chain(&target, &trusted, &fetcher, T0)
            .await
            .expect_err("must exhaust budget");
        assert!(
            matches!(
                err,
                DiscoveryError::FetchBudgetExhausted {
                    fetched,
                    max: MAX_DISCOVERY_FETCHES
                } if fetched == MAX_DISCOVERY_FETCHES
            ),
            "expected FetchBudgetExhausted, got {err:?}"
        );
    }

    #[tokio::test]
    async fn cycle_does_not_loop_forever() {
        // A → B → A. BFS visits A, then B, then A is already-visited so
        // it doesn't re-enqueue. Target unreachable terminates cleanly.
        let (a_ks, a_sks, a_bytes) = site_with_seed(0xA0);
        let (_b_ks, b_sks, b_bytes) = site_with_seed(0xB0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_b = DidUri::new("did:web:b.example").unwrap();
        let did_c = DidUri::new("did:web:c.example").unwrap();

        let a_to_b = mint_tc_bytes(
            "did:web:a.example",
            "did:web:b.example",
            &a_sks,
            b_bytes,
            &["mesh.peer"],
            parent_caps(),
            T0,
            T0 + TWO_YEARS_MS,
        );
        let b_to_a = mint_tc_bytes(
            "did:web:b.example",
            "did:web:a.example",
            &b_sks,
            a_bytes,
            &["mesh.peer"],
            ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            T0,
            T0 + TWO_YEARS_MS,
        );
        let fetcher = InMemoryBundleFetcher::new();
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![a_to_b],
                published_at: T0,
            },
        );
        fetcher.insert(
            did_b.clone(),
            XSiteTrustBundle {
                issuer: did_b.clone(),
                tcs: vec![b_to_a],
                published_at: T0,
            },
        );

        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];
        let err = discover_chain(&did_c, &trusted, &fetcher, T0 + 1000)
            .await
            .expect_err("cycle terminates with target_unreachable");
        assert!(matches!(err, DiscoveryError::TargetUnreachable { .. }));
        // BFS fetched A once + B once + tried A again (already
        // visited, skipped before fetch). 2 fetches total.
        assert_eq!(fetcher.fetch_count(), 2);
    }

    #[tokio::test]
    async fn bundle_hygiene_drops_foreign_tcs() {
        // A's bundle contains a TC issued by B (not A). The BFS
        // must drop it; otherwise an adversary controlling A could
        // smuggle a forged "B → target" edge.
        let (a_ks, _a_sks, _) = site_with_seed(0xA0);
        let (_b_ks, b_sks, _) = site_with_seed(0xB0);
        let (_t_ks, _, t_bytes) = site_with_seed(0xC0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_t = DidUri::new("did:web:target.example").unwrap();

        // TC says B → target, but it's published in A's bundle.
        let forged = mint_tc_bytes(
            "did:web:b.example",
            "did:web:target.example",
            &b_sks,
            t_bytes,
            &["mesh.peer"],
            parent_caps(),
            T0,
            T0 + TWO_YEARS_MS,
        );
        let fetcher = InMemoryBundleFetcher::new();
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![forged],
                published_at: T0,
            },
        );

        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];
        let err = discover_chain(&did_t, &trusted, &fetcher, T0 + 1000)
            .await
            .expect_err("foreign TC dropped → unreachable");
        assert!(matches!(err, DiscoveryError::TargetUnreachable { .. }));
    }

    #[tokio::test]
    async fn malformed_bundle_entry_surfaces_distinct_error() {
        // A bundle whose `tcs[0]` is garbage bytes (not a valid
        // HybridEnvelope44). The BFS must surface
        // `MalformedBundleEntry` rather than `TargetUnreachable`,
        // distinguishing "graph is broken" from "graph doesn't
        // reach target" (L11).
        let (a_ks, _, _) = site_with_seed(0xA0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_t = DidUri::new("did:web:target.example").unwrap();

        let fetcher = InMemoryBundleFetcher::new();
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![b"not a valid HybridEnvelope44".to_vec()],
                published_at: T0,
            },
        );
        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];

        let err = discover_chain(&did_t, &trusted, &fetcher, T0 + 1000)
            .await
            .expect_err("malformed bundle entry");
        assert!(
            matches!(
                err,
                DiscoveryError::MalformedBundleEntry { ref target, malformed: 1 }
                if target == &did_t
            ),
            "expected MalformedBundleEntry{{malformed:1}}, got {err:?}"
        );
    }

    #[tokio::test]
    async fn depth_prune_surfaces_chain_too_deep() {
        // Build a linear A → S1 → S2 → … of length MAX_CHAIN_HOPS+1
        // and target the dangling tail. The BFS will assemble the
        // first MAX_CHAIN_HOPS hops, then prune the would-be (cap+1)th
        // expansion at the depth check, never reaching the target.
        // Termination must surface `ChainTooDeep` so operators
        // distinguish "federation diameter exceeds our cap" from
        // "target unreachable."
        let (a_ks, a_sks, _) = site_with_seed(0xA0);
        let did_a = DidUri::new("did:web:a.example").unwrap();
        let did_target = DidUri::new("did:web:tail.example").unwrap();

        // Mint MAX_CHAIN_HOPS hops: A → S1 → S2 → … → S{MAX_CHAIN_HOPS-1}
        // → tail. That's MAX_CHAIN_HOPS hops total. The walker accepts
        // chains UP TO MAX_CHAIN_HOPS, so a chain of exactly that
        // depth IS reachable; we need to push past it.
        //
        // Strategy: build MAX_CHAIN_HOPS+2 hops total. The first
        // MAX_CHAIN_HOPS pop off cleanly; the (cap+1)th BFS frontier
        // entry triggers the depth-cap prune; tail is never reached.
        let fetcher = InMemoryBundleFetcher::new();
        let total_hops = MAX_CHAIN_HOPS + 2;
        // Each hop's subject becomes the next hop's issuer; we reuse
        // one shared keyset to avoid `total_hops` distinct ML-DSA-44
        // signing call sites (each TC's signature passes verify only
        // if the matching pubkey is `subject_root_pubkeys` of the
        // PRIOR TC, which we set explicitly here).
        let (_, shared_sks, shared_bytes) = site_with_seed(0xBB);
        // First TC: A → S1 (signed by A, subject is shared keyset).
        let first = mint_tc_bytes(
            "did:web:a.example",
            "did:web:s1.example",
            &a_sks,
            shared_bytes.clone(),
            &["mesh.peer"],
            parent_caps(),
            T0,
            T0 + TWO_YEARS_MS,
        );
        fetcher.insert(
            did_a.clone(),
            XSiteTrustBundle {
                issuer: did_a.clone(),
                tcs: vec![first],
                published_at: T0,
            },
        );
        // Intermediate hops S_i → S_{i+1}, all signed by `shared_sks`
        // (so each subject_root_pubkeys = shared_bytes is consistent).
        for i in 1..total_hops {
            let issuer = format!("did:web:s{i}.example");
            let subject = if i + 1 == total_hops {
                "did:web:tail.example".to_string()
            } else {
                format!("did:web:s{}.example", i + 1)
            };
            let envelope = mint_tc_bytes(
                &issuer,
                &subject,
                &shared_sks,
                shared_bytes.clone(),
                &["mesh.peer"],
                ScopeSet::from_strings(["mesh.peer"]).unwrap(),
                T0,
                T0 + TWO_YEARS_MS,
            );
            fetcher.insert(
                DidUri::new(issuer.clone()).unwrap(),
                XSiteTrustBundle {
                    issuer: DidUri::new(issuer).unwrap(),
                    tcs: vec![envelope],
                    published_at: T0,
                },
            );
        }

        let trusted = [TrustedRoot {
            site: did_a.clone(),
            root_pubkeys: (&a_ks).into(),
        }];
        let err = discover_chain(&did_target, &trusted, &fetcher, T0 + 1000)
            .await
            .expect_err("depth prune");
        assert!(
            matches!(
                err,
                DiscoveryError::ChainTooDeep { ref target, pruned, max }
                if target == &did_target && pruned >= 1 && max == MAX_CHAIN_HOPS
            ),
            "expected ChainTooDeep, got {err:?}"
        );
    }

    #[tokio::test]
    async fn in_memory_fetcher_unknown_did_uses_fetcher_unknown_variant() {
        // Sanity-check that the in-memory fetcher reports
        // FetcherUnknown (not Http) when a DID has no bundle. The
        // BFS engine treats both the same (skip + continue), but
        // the error-message accuracy is the L11 surface.
        let fetcher = InMemoryBundleFetcher::new();
        let unknown = DidUri::new("did:web:nowhere.example").unwrap();
        let result = fetcher.fetch(&unknown).await;
        assert!(
            matches!(
                result,
                Err(DiscoveryError::FetcherUnknown { ref did }) if did == &unknown
            ),
            "expected FetcherUnknown, got {result:?}"
        );
    }
}
