//! Transfer an existing authenticated observation over the private Site
//! operator socket. Both processes use the same Linux boot clock.

use std::{
    num::NonZeroU64,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

use futures_util::StreamExt as _;
use prudent_core::{
    clock::{DecisionTimeError, DecisionTimeSource, ElapsedClock, TimeInterval},
    roughtime::{HoldoverPolicy, RoughtimeAnchor, RoughtimeHoldover},
};
use serde::{Deserialize, Serialize};

const MAX_RESPONSE_BYTES: usize = 1024;
pub const OPERATOR_TIME_PATH: &str = "/authority-time";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalTimeObservation {
    time_namespace: u64,
    earliest_ms: u64,
    latest_ms: u64,
    received_at_ms: u64,
    oldest_at_ms: u64,
    max_elapsed_ms: NonZeroU64,
    max_width_ms: NonZeroU64,
    max_drift_ppm: u32,
}

impl LocalTimeObservation {
    pub fn from_anchor(anchor: RoughtimeAnchor) -> Result<Self, LocalTimeError> {
        Ok(Self {
            time_namespace: time_namespace()?,
            earliest_ms: anchor.received.earliest_ms(),
            latest_ms: anchor.received.latest_ms(),
            received_at_ms: anchor.received_at_ms,
            oldest_at_ms: anchor.oldest_at_ms,
            max_elapsed_ms: anchor.policy.max_elapsed_ms,
            max_width_ms: anchor.policy.max_width_ms,
            max_drift_ppm: anchor.policy.max_drift_ppm,
        })
    }

    fn into_anchor(self) -> Result<RoughtimeAnchor, LocalTimeError> {
        if self.time_namespace != time_namespace()? {
            return Err(LocalTimeError::TimeNamespace);
        }
        Ok(RoughtimeAnchor {
            received: TimeInterval::new(self.earliest_ms, self.latest_ms)?,
            received_at_ms: self.received_at_ms,
            oldest_at_ms: self.oldest_at_ms,
            policy: HoldoverPolicy {
                max_elapsed_ms: self.max_elapsed_ms,
                max_width_ms: self.max_width_ms,
                max_drift_ppm: self.max_drift_ppm,
            },
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LocalTimeError {
    #[error("authenticated time requires a private, absolute operator socket")]
    Socket,
    #[error("authenticated time is unavailable from the operator socket")]
    Unavailable,
    #[error("invalid authenticated time observation from the operator socket")]
    Observation,
    #[error(transparent)]
    Clock(#[from] DecisionTimeError),
    #[error("authenticated time requires a suspend-inclusive boot clock")]
    Platform,
    #[error("operator and client require the same Linux time namespace")]
    TimeNamespace,
}

/// Read the trusted operator's current authenticated anchor. The caller
/// selects the Site socket on the same host. The original holdover budget
/// follows the anchor, including elapsed time spent transferring it.
pub async fn load_operator_time(socket: &Path) -> Result<DecisionTimeSource, LocalTimeError> {
    Ok(DecisionTimeSource::Interval(Arc::new(
        load_holdover(socket).await?,
    )))
}

/// Read an observation for a service that needs to reserve time to stop.
pub async fn load_holdover(socket: &Path) -> Result<RoughtimeHoldover, LocalTimeError> {
    let elapsed = boot_elapsed_clock()?;
    let is_private = |path: &Path, is_socket: bool| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| {
            meta.permissions().mode() & 0o077 == 0
                && if is_socket {
                    meta.file_type().is_socket()
                } else {
                    meta.is_dir()
                }
        })
    };
    if !socket.is_absolute()
        || !is_private(socket, true)
        || !socket
            .parent()
            .is_some_and(|parent| is_private(parent, false))
    {
        return Err(LocalTimeError::Socket);
    }
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|_| LocalTimeError::Unavailable)?;
    let response = client
        .get(format!("http://localhost{OPERATOR_TIME_PATH}"))
        .send()
        .await
        .map_err(|_| LocalTimeError::Unavailable)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(LocalTimeError::Unavailable);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| LocalTimeError::Unavailable)?;
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(LocalTimeError::Observation);
        }
        body.extend_from_slice(&chunk);
    }
    let observation: LocalTimeObservation =
        serde_json::from_slice(&body).map_err(|_| LocalTimeError::Observation)?;
    Ok(RoughtimeHoldover::from_trusted_anchor(
        observation.into_anchor()?,
        elapsed,
    )?)
}

#[cfg(target_os = "linux")]
fn time_namespace() -> Result<u64, LocalTimeError> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self/ns/time")
        .map(|namespace| namespace.ino())
        .map_err(|_| LocalTimeError::TimeNamespace)
}

#[cfg(not(target_os = "linux"))]
fn time_namespace() -> Result<u64, LocalTimeError> {
    Err(LocalTimeError::Platform)
}

#[cfg(target_os = "linux")]
pub fn boot_elapsed_clock() -> Result<Arc<dyn ElapsedClock>, LocalTimeError> {
    #[derive(Debug)]
    struct BootElapsed;

    impl ElapsedClock for BootElapsed {
        fn elapsed_ms(&self) -> Option<u64> {
            use rustix::time::{clock_gettime, ClockId};

            let time = clock_gettime(ClockId::Boottime);
            let seconds = u64::try_from(time.tv_sec).ok()?.checked_mul(1000)?;
            seconds.checked_add(u64::try_from(time.tv_nsec).ok()? / 1_000_000)
        }
    }

    Ok(Arc::new(BootElapsed))
}

#[cfg(not(target_os = "linux"))]
pub fn boot_elapsed_clock() -> Result<Arc<dyn ElapsedClock>, LocalTimeError> {
    Err(LocalTimeError::Platform)
}
