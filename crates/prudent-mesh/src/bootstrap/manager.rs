//! BootstrapManager — coordinates all three discovery sources.
//!
//! [`BootstrapManager::spawn`] starts a background task that:
//!
//! 1. Loads the static bootstrap list (if configured) and immediately
//!    sends [`BootstrapCandidate`] values.
//! 2. Starts mDNS browse + advertise (if enabled).
//! 3. Optionally fetches the admission-layer bootstrap list (feature-gated).
//!
//! For the admission-served path, callers invoke
//! [`BootstrapManager::spawn_with_admission`] with the extra
//! `Verifier` / `DidResolver` / `reqwest::Client` / clock handles.
//! Per ADR-0064, the manager threads the verified `BootstrapList`
//! into the candidate stream just like the static and mDNS paths.
//!
//! The caller drains the returned `mpsc::Receiver<BootstrapCandidate>`
//! and initiates QUIC connections.

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;

use super::mdns::MdnsBootstrap;
use super::types::{BootstrapCandidate, BootstrapConfig, BootstrapList, BootstrapSource};

#[cfg(feature = "admission-bootstrap")]
use std::sync::Arc;
#[cfg(feature = "admission-bootstrap")]
use std::time::Duration;

#[cfg(feature = "admission-bootstrap")]
use prudent_admission::did_resolver::DidResolver;
#[cfg(feature = "admission-bootstrap")]
use prudent_admission::verifier::Verifier;
#[cfg(feature = "admission-bootstrap")]
use prudent_core::clock::Clock;

#[cfg(feature = "admission-bootstrap")]
use super::admission::fetch_signed_bootstrap_list;

/// Caller-supplied dependencies for the admission-served bootstrap
/// fetch loop (ADR-0064). Constructed once by the operator and passed
/// to [`BootstrapManager::spawn_with_admission`].
#[cfg(feature = "admission-bootstrap")]
pub struct AdmissionFetchDeps {
    /// The Site DID URI whose `MeshRoutingBootstrap2025` service entry
    /// will be polled.
    pub site_did_uri: String,
    /// Admission `Verifier` configured with the trusted roots for the
    /// federation that signs the list.
    pub verifier: Arc<Verifier>,
    /// DID resolver (reused across calls for cache hits).
    pub resolver: Arc<DidResolver>,
    /// HTTP client (reused for connection pooling).
    pub client: Arc<reqwest::Client>,
    /// Caller-supplied wall clock (L26). Production wires
    /// `SystemClock`; tests wire `FixedClock`.
    pub clock: Arc<dyn Clock>,
    /// Interval between fetch attempts. The admission-served list
    /// updates rarely; a 1-hour default is reasonable.
    pub fetch_interval: Duration,
}

/// Coordinates bootstrap sources. The background task is owned by the
/// [`JoinHandle`] returned from [`Self::spawn`] / [`Self::spawn_with_admission`].
pub struct BootstrapManager;

impl BootstrapManager {
    /// Spawn the bootstrap coordinator without the admission-served
    /// fetch loop. See [`Self::spawn_with_admission`] for the variant
    /// that wires admission discovery into the candidate stream.
    pub fn spawn(
        config: BootstrapConfig,
        network_gid: NetworkGid,
        thumbprint: PubkeyThumbprint,
        port: u16,
    ) -> (JoinHandle<()>, mpsc::Receiver<BootstrapCandidate>) {
        let (candidates_tx, candidates_rx) = mpsc::channel(256);
        let handle = tokio::spawn(coordinator_task(
            config,
            network_gid,
            thumbprint,
            port,
            candidates_tx,
            #[cfg(feature = "admission-bootstrap")]
            None,
        ));
        (handle, candidates_rx)
    }

    /// Spawn the bootstrap coordinator with the admission-served
    /// signed-bootstrap-list fetch loop wired in (ADR-0064).
    ///
    /// The loop calls [`fetch_signed_bootstrap_list`] every
    /// `admission_deps.fetch_interval`, validates the result, and
    /// streams each verified peer's addresses as `BootstrapCandidate`s
    /// (one per address) with source `BootstrapSource::AdmissionLayer`.
    ///
    /// `config.admission_enabled` must be `true` or the loop is a
    /// no-op (the operator may disable admission discovery at runtime
    /// without code changes).
    #[cfg(feature = "admission-bootstrap")]
    pub fn spawn_with_admission(
        config: BootstrapConfig,
        network_gid: NetworkGid,
        thumbprint: PubkeyThumbprint,
        port: u16,
        admission_deps: AdmissionFetchDeps,
    ) -> (JoinHandle<()>, mpsc::Receiver<BootstrapCandidate>) {
        let (candidates_tx, candidates_rx) = mpsc::channel(256);
        let handle = tokio::spawn(coordinator_task(
            config,
            network_gid,
            thumbprint,
            port,
            candidates_tx,
            Some(admission_deps),
        ));
        (handle, candidates_rx)
    }
}

async fn coordinator_task(
    config: BootstrapConfig,
    network_gid: NetworkGid,
    thumbprint: PubkeyThumbprint,
    port: u16,
    candidates_tx: mpsc::Sender<BootstrapCandidate>,
    #[cfg(feature = "admission-bootstrap")] admission_deps: Option<AdmissionFetchDeps>,
) {
    // --- static list (immediate) -----------------------------------
    if let Some(path) = config.static_list_path {
        match BootstrapList::load_from_file(&path) {
            Ok(list) => {
                for peer in list.peers {
                    for addr in peer.addresses {
                        let candidate = BootstrapCandidate {
                            thumbprint: peer.thumbprint,
                            address: addr,
                            source: BootstrapSource::StaticList,
                        };
                        if candidates_tx.send(candidate).await.is_err() {
                            return;
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!("static bootstrap list load failed: {e}");
            }
        }
    }

    // --- mDNS (event-driven) --------------------------------------
    if config.mdns_enabled {
        match MdnsBootstrap::new() {
            Ok(mdns) => {
                if let Err(e) = mdns.advertise(thumbprint, network_gid, port) {
                    tracing::warn!("mdns advertise failed: {e}");
                }
                if let Err(e) = mdns.start_browse(network_gid, candidates_tx.clone()) {
                    tracing::warn!("mdns browse failed: {e}");
                }
            }
            Err(e) => {
                tracing::warn!("mdns daemon creation failed: {e}");
            }
        }
    }

    // --- admission layer (periodic, feature-gated) ----------------
    #[cfg(feature = "admission-bootstrap")]
    if config.admission_enabled {
        if let Some(deps) = admission_deps {
            let candidates_tx = candidates_tx.clone();
            tokio::spawn(admission_fetch_loop(deps, network_gid, candidates_tx));
        } else {
            // Operator opted into admission discovery but didn't
            // supply the fetch deps — log so the misconfiguration is
            // visible (L11) rather than a silent dead path.
            tracing::warn!(
                "admission-bootstrap enabled but no AdmissionFetchDeps supplied; \
                 call BootstrapManager::spawn_with_admission to wire it"
            );
        }
    }

    // Keep the task alive so any spawned subtasks (mDNS browse,
    // admission loop) continue running. Exit when the receiver drops.
    let _ = candidates_tx.closed().await;
}

#[cfg(feature = "admission-bootstrap")]
async fn admission_fetch_loop(
    deps: AdmissionFetchDeps,
    expected_network_gid: NetworkGid,
    candidates_tx: mpsc::Sender<BootstrapCandidate>,
) {
    let AdmissionFetchDeps {
        site_did_uri,
        verifier,
        resolver,
        client,
        clock,
        fetch_interval,
    } = deps;

    loop {
        let time = prudent_core::clock::DecisionTime::new(clock.clone());
        match fetch_signed_bootstrap_list(
            &site_did_uri,
            &resolver,
            &client,
            &verifier,
            expected_network_gid,
            time,
        )
        .await
        {
            Ok(list) => {
                for peer in list.peers {
                    for addr in peer.addresses {
                        let candidate = BootstrapCandidate {
                            thumbprint: peer.thumbprint,
                            address: addr,
                            source: BootstrapSource::AdmissionLayer,
                        };
                        if candidates_tx.send(candidate).await.is_err() {
                            return;
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!("admission-served bootstrap fetch failed for {site_did_uri}: {e}");
            }
        }
        tokio::time::sleep(fetch_interval).await;
    }
}
