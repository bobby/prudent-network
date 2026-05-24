//! mDNS bootstrap discovery per `MESH_ROUTING.md §5.1`.
//!
//! Service type: `_mesh-routing._udp.local.`
//!
//! TXT properties:
//! - `v`     — wire-format version ("1")
//! - `thumb` — hex-encoded 32-byte pubkey thumbprint
//! - `net`   — hex-encoded 5-byte network GID
//!
//! Addresses and port are carried in the standard mDNS SRV + A/AAAA
//! records; the TXT record is used for the application-level filter
//! (`net`) and identity binding (`thumb`).

use std::net::SocketAddr;
use std::sync::Arc;

use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;

use super::types::{BootstrapCandidate, BootstrapError, BootstrapSource};

/// The mDNS service type for Prudent Mesh bootstrap.
pub const MESH_ROUTING_SERVICE_TYPE: &str = "_mesh-routing._udp.local.";

/// Owns the `ServiceDaemon` and provides browse + advertise.
pub struct MdnsBootstrap {
    daemon: Arc<ServiceDaemon>,
}

impl MdnsBootstrap {
    /// Create a new mDNS daemon. Fails only if the daemon cannot bind
    /// its internal sockets.
    pub fn new() -> Result<Self, BootstrapError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| BootstrapError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("mdns daemon init: {e}"),
            )))?;
        Ok(Self {
            daemon: Arc::new(daemon),
        })
    }

    /// Start browsing for peers on the given network.  Returns a
    /// `JoinHandle` that runs a blocking recv loop in `spawn_blocking`.
    /// Each discovered matching peer produces one or more
    /// [`BootstrapCandidate`] structs sent over `candidates_tx`.
    pub fn start_browse(
        &self,
        network_gid: NetworkGid,
        mut candidates_tx: mpsc::Sender<BootstrapCandidate>,
    ) -> Result<JoinHandle<()>, BootstrapError> {
        let net_hex = hex::encode(network_gid.as_bytes());
        let receiver = self
            .daemon
            .browse(MESH_ROUTING_SERVICE_TYPE)
            .map_err(|e| BootstrapError::Decode(format!("mdns browse: {e}")))?;
        let daemon = Arc::clone(&self.daemon);

        #[cfg(not(madsim))]
        let handle = {
            tokio::task::spawn_blocking(move || {
                while let Ok(event) = receiver.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            if let Err(e) = handle_resolved(&info, &net_hex, &mut candidates_tx) {
                                tracing::debug!("mdns resolved service failed filter: {e}");
                            }
                        }
                        ServiceEvent::SearchStopped(_) => {
                            tracing::debug!("mdns browse search stopped");
                            break;
                        }
                        _ => {}
                    }
                }
                // Explicitly drop the daemon reference so the daemon stays
                // alive as long as this task.
                let _ = daemon;
            })
        };

        // Under madsim there is no real multicast network; the browse
        // task is a no-op that keeps the daemon alive until dropped.
        #[cfg(madsim)]
        let handle = tokio::spawn(async move {
            let _ = daemon;
            std::future::pending::<()>().await;
        });

        Ok(handle)
    }

    /// Advertise this node as a bootstrap peer.
    pub fn advertise(
        &self,
        thumbprint: PubkeyThumbprint,
        network_gid: NetworkGid,
        port: u16,
    ) -> Result<(), BootstrapError> {
        let thumb_hex = hex::encode(thumbprint.as_bytes());
        let net_hex = hex::encode(network_gid.as_bytes());
        let properties = [
            ("v", "1"),
            ("thumb", thumb_hex.as_str()),
            ("net", net_hex.as_str()),
        ];

        let service_info = ServiceInfo::new(
            MESH_ROUTING_SERVICE_TYPE,
            &format!("prudent-{}", thumb_hex),
            "prudent.local.",
            "",
            port,
            &properties[..],
        )
        .map_err(|e| BootstrapError::Decode(format!("mdns service info: {e}")))?
        .enable_addr_auto();

        self.daemon
            .register(service_info)
            .map_err(|e| BootstrapError::Decode(format!("mdns register: {e}")))?;
        Ok(())
    }
}

fn handle_resolved(
    info: &ResolvedService,
    expected_net_hex: &str,
    candidates_tx: &mut mpsc::Sender<BootstrapCandidate>,
) -> Result<(), BootstrapError> {
    // Filter by network GID.
    let net_prop = info
        .txt_properties
        .get_property_val_str("net")
        .ok_or_else(|| BootstrapError::Decode("missing TXT 'net'".into()))?;
    if net_prop != expected_net_hex {
        return Err(BootstrapError::Decode(format!(
            "network mismatch: expected {expected_net_hex}, got {net_prop}"
        )));
    }

    // Extract thumbprint.
    let thumb_hex = info
        .txt_properties
        .get_property_val_str("thumb")
        .ok_or_else(|| BootstrapError::Decode("missing TXT 'thumb'".into()))?;
    let thumb_bytes = hex::decode(thumb_hex)
        .map_err(|e| BootstrapError::Decode(format!("bad thumb hex: {e}")))?;
    if thumb_bytes.len() != 32 {
        return Err(BootstrapError::InvalidThumbprint(thumb_bytes.len()));
    }
    let thumbprint = PubkeyThumbprint(thumb_bytes.try_into().expect("length checked"));

    let port = info.port;
    for scoped in &info.addresses {
        let ip = scoped.to_ip_addr();
        let socket_addr = SocketAddr::new(ip, port);
        let candidate = BootstrapCandidate {
            thumbprint,
            address: socket_addr,
            source: BootstrapSource::Mdns,
        };
        // Use `try_send` so a slow consumer doesn't stall the browse
        // loop.  Dropped candidates are silently lost — the transport
        // layer's own retry / rediscovery covers this.
        let _ = candidates_tx.try_send(candidate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sanity-check that `MdnsBootstrap::new()` can create a daemon.
    /// Does NOT browse or advertise (would need a real network).
    #[test]
    fn daemon_creation_ok() {
        let _mdns = MdnsBootstrap::new().expect("daemon must create on this host");
    }
}
