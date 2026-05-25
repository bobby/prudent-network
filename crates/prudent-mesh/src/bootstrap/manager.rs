//! BootstrapManager — coordinates all three discovery sources.
//!
//! [`BootstrapManager::spawn`] starts a background task that:
//!
//! 1. Loads the static bootstrap list (if configured) and immediately
//!    sends [`BootstrapCandidate`] values.
//! 2. Starts mDNS browse + advertise (if enabled).
//! 3. Optionally fetches the admission-layer bootstrap list (feature-gated).
//!
//! The caller drains the returned `mpsc::Receiver<BootstrapCandidate>`
//! and initiates QUIC connections.

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;

use super::mdns::MdnsBootstrap;
use super::types::{BootstrapCandidate, BootstrapConfig, BootstrapList, BootstrapSource};

/// Coordinates bootstrap sources.  The background task is owned by
/// the [`JoinHandle`] returned from [`spawn`].
pub struct BootstrapManager;

impl BootstrapManager {
    /// Spawn the bootstrap coordinator.
    ///
    /// Returns a `(JoinHandle<()>, mpsc::Receiver<BootstrapCandidate>)`
    /// pair.  The handle drives the background work; the receiver
    /// yields discovered peers.
    pub fn spawn(
        config: BootstrapConfig,
        network_gid: NetworkGid,
        thumbprint: PubkeyThumbprint,
        port: u16,
    ) -> (JoinHandle<()>, mpsc::Receiver<BootstrapCandidate>) {
        let (candidates_tx, candidates_rx) = mpsc::channel(256);

        let handle = tokio::spawn(async move {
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
                                    // Receiver dropped — shut down.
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
                // The production admission-fetch loop is gated on signed
                // BootstrapList support — ROADMAP §4.3 OPEN row
                // "Admission-served bootstrap signature verification".
                // The fetch primitive in bootstrap/admission.rs is
                // exercised by integration tests; the production runner
                // will not wire trust-on-fetch into peer admission.
                tracing::debug!(
                    "admission-layer bootstrap enabled — fetch loop gated on \
                     signed BootstrapList (v1 follow-up, ROADMAP §4.3)"
                );
            }

            // Keep the task alive so the mDNS browse handle (if any)
            // continues running.  The task exits when the receiver
            // is dropped (signalled by the send-failure path above).
            let _ = candidates_tx.closed().await;
        });

        (handle, candidates_rx)
    }
}
