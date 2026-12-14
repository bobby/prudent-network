//! Synthetic TCP time authorities for the Linux stock-service test.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use ed25519_dalek::{Signer, SigningKey};
use prudent_core::clock::{Clock, SystemClock};
use sha2::{Digest, Sha512};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

pub struct TimeServers {
    enabled: Arc<AtomicBool>,
    listeners: Vec<(SocketAddr, [u8; 32], JoinHandle<()>)>,
}

impl TimeServers {
    pub async fn start() -> Self {
        let enabled = Arc::new(AtomicBool::new(true));
        let mut listeners = Vec::new();
        for seed in [0x31, 0x32, 0x33] {
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let root = SigningKey::from_bytes(&[seed; 32]);
            let public = root.verifying_key().to_bytes();
            let enabled = Arc::clone(&enabled);
            let task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = socket.accept().await {
                    let mut request = [0; 1036];
                    if stream.read_exact(&mut request).await.is_ok()
                        && enabled.load(Ordering::SeqCst)
                    {
                        let _ = stream.write_all(&response(&root, &request)).await;
                    }
                }
            });
            listeners.push((address, public, task));
        }
        Self { enabled, listeners }
    }

    pub fn set_available(&self, available: bool) {
        self.enabled.store(available, Ordering::SeqCst);
    }

    pub fn config(&self) -> String {
        let mut config = String::from(
            r#"
[authenticated_time]
refresh_ms = 1000
max_round_trip_ms = 500
max_radius_seconds = 1
max_holdover_ms = 3500
max_uncertainty_ms = 4000
max_drift_ppm = 100
"#,
        );
        for (address, key, _) in &self.listeners {
            config.push_str(&format!(
                "\n[[authenticated_time.servers]]\ntcp_address = \"{address}\"\npublic_key = \"{}\"\n",
                hex::encode(key)
            ));
        }
        config
    }
}

impl Drop for TimeServers {
    fn drop(&mut self) {
        for (_, _, task) in &self.listeners {
            task.abort();
        }
    }
}

fn message<const N: usize>(fields: [(&[u8; 4], &[u8]); N]) -> Vec<u8> {
    let mut fields = fields;
    fields.sort_by_key(|(tag, _)| u32::from_le_bytes(**tag));
    let mut bytes = (N as u32).to_le_bytes().to_vec();
    let mut offset = 0u32;
    for (_, field) in &fields[..N - 1] {
        offset += field.len() as u32;
        bytes.extend(offset.to_le_bytes());
    }
    for (tag, _) in fields {
        bytes.extend(tag);
    }
    for (_, field) in fields {
        bytes.extend(field);
    }
    bytes
}

fn sign(key: &SigningKey, context: &[u8], message: &[u8]) -> [u8; 64] {
    key.sign(&[context, message].concat()).to_bytes()
}

fn response(root: &SigningKey, request: &[u8; 1036]) -> Vec<u8> {
    // Request layout is independently checked by the OpenSSL vectors.
    let nonce = &request[88..120];
    let now = SystemClock.now_ms() / 1000;
    let delegate = SigningKey::from_bytes(&root.to_bytes().map(|byte| byte ^ 0xff));
    let delegation = message([
        (b"PUBK", &delegate.verifying_key().to_bytes()),
        (b"MINT", &(now - 60).to_le_bytes()),
        (b"MAXT", &(now + 60).to_le_bytes()),
    ]);
    let cert = message([
        (b"DELE", &delegation),
        (
            b"SIG\0",
            &sign(root, b"Roughtime v1 delegation signature\0", &delegation),
        ),
    ]);
    let leaf = Sha512::new()
        .chain_update([0])
        .chain_update(request)
        .finalize();
    let reply = message([
        (b"VER\0", &1u32.to_le_bytes()),
        (b"RADI", &1u32.to_le_bytes()),
        (b"MIDP", &now.to_le_bytes()),
        (b"VERS", &1u32.to_le_bytes()),
        (b"ROOT", &leaf[..32]),
    ]);
    let response = message([
        (
            b"SIG\0",
            &sign(&delegate, b"Roughtime v1 response signature\0", &reply),
        ),
        (b"NONC", nonce),
        (b"TYPE", &1u32.to_le_bytes()),
        (b"PATH", &[]),
        (b"SREP", &reply),
        (b"CERT", &cert),
        (b"INDX", &0u32.to_le_bytes()),
    ]);
    [
        &b"ROUGHTIM"[..],
        &(response.len() as u32).to_le_bytes(),
        &response,
    ]
    .concat()
}
