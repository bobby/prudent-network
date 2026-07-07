//! Local-UDS stats surface for `prudent-l2d`. One socket per daemon;
//! each connection is a single line exchange — the client writes a
//! request line, the server writes the Prometheus counter dump. The
//! socket is published atomically at mode 0600 (bind at a sibling temp
//! path, chmod, rename) to close the bind→chmod TOCTOU without a
//! process-global umask (the meshd #26 fix).

#![cfg(all(unix, not(madsim)))]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

use crate::counters::L2Counters;

const MAX_REQUEST_BYTES: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    #[error("UDS bind at {path}: {source}")]
    Bind {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("UDS chmod at {path}: {source}")]
    Chmod {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("UDS publish (rename) to {path}: {source}")]
    Publish {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Spawn the stats UDS listener; the returned handle is aborted on
/// shutdown.
pub fn spawn_stats_listener(
    path: &Path,
    counters: Arc<L2Counters>,
) -> Result<JoinHandle<()>, StatsError> {
    use std::os::unix::fs::PermissionsExt as _;

    let _ = std::fs::remove_file(path);
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    let _ = std::fs::remove_file(&tmp_path);

    let listener = UnixListener::bind(&tmp_path).map_err(|e| StatsError::Bind {
        path: tmp_path.clone(),
        source: e,
    })?;
    if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StatsError::Chmod {
            path: tmp_path,
            source: e,
        });
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StatsError::Publish {
            path: path.to_path_buf(),
            source: e,
        });
    }

    let path_for_log = path.to_path_buf();
    let handle = tokio::spawn(async move {
        tracing::info!(socket = %path_for_log.display(), "l2 stats UDS listening");
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let c = Arc::clone(&counters);
                    tokio::spawn(async move {
                        // Drain (and bound) the request line; the reply
                        // is always the full Prometheus dump.
                        let mut buf = [0u8; MAX_REQUEST_BYTES];
                        let _ = stream.read(&mut buf).await;
                        let body = c.render_prometheus();
                        let _ = stream.write_all(body.as_bytes()).await;
                    });
                }
                Err(err) => {
                    tracing::warn!(error = %err, "l2 stats UDS accept error");
                }
            }
        }
    });
    Ok(handle)
}
