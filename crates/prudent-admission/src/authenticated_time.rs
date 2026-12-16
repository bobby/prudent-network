//! Site-configured Roughtime polling for an admission authority.

use std::{
    io,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::local_time::{boot_elapsed_clock, LocalTimeError, LocalTimeObservation};
use prudent_core::{
    clock::{DecisionTimeError, ElapsedClock, IntervalClock, TimeInterval},
    roughtime::{
        response_body_length, HoldoverPolicy, MeasurementPolicy, RoughtimeError, RoughtimeHoldover,
        RoughtimeMeasurement, HEADER_BYTES, MAX_RESPONSE_BYTES,
    },
};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use zeroize::Zeroizing;

const INITIAL_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    servers: [ServerConfig; 3],
    refresh_ms: NonZeroU64,
    max_round_trip_ms: NonZeroU64,
    max_radius_seconds: NonZeroU32,
    max_holdover_ms: NonZeroU64,
    max_uncertainty_ms: NonZeroU64,
    max_drift_ppm: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    tcp_address: SocketAddr,
    #[serde(deserialize_with = "time_server_key")]
    public_key: [u8; 32],
}

#[derive(Clone, Copy)]
struct Server {
    address: SocketAddr,
    key: [u8; 32],
}

#[derive(Debug, Default)]
pub struct AuthenticatedClock(Mutex<ClockState>);

#[derive(Debug, Default)]
struct ClockState {
    holdover: Option<RoughtimeHoldover>,
    published: Option<TimeInterval>,
}

impl ClockState {
    fn holdover(&self) -> Result<&RoughtimeHoldover, DecisionTimeError> {
        self.holdover
            .as_ref()
            .ok_or(DecisionTimeError::HoldoverUnavailable)
    }

    fn publish(&mut self, interval: TimeInterval) -> Result<TimeInterval, DecisionTimeError> {
        if let Some(previous) = self.published {
            for (now, last) in [
                (interval.earliest_ms(), previous.earliest_ms()),
                (interval.latest_ms(), previous.latest_ms()),
            ] {
                if now < last {
                    return Err(DecisionTimeError::Regression { now, last });
                }
            }
        }
        self.published = Some(interval);
        Ok(interval)
    }
}

impl IntervalClock for AuthenticatedClock {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| DecisionTimeError::HoldoverUnavailable)?;
        let interval = state.holdover()?.checked_interval()?;
        state.publish(interval)
    }
}

impl AuthenticatedClock {
    pub fn observation(&self) -> Result<LocalTimeObservation, LocalTimeError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| DecisionTimeError::HoldoverUnavailable)?;
        let (anchor, interval) = state.holdover()?.trusted_anchor()?;
        let observation = LocalTimeObservation::from_anchor(anchor)?;
        state.publish(interval)?;
        Ok(observation)
    }

    fn renew(&self, holdover: RoughtimeHoldover) -> Result<(), DecisionTimeError> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| DecisionTimeError::HoldoverUnavailable)?;
        let previous = state.holdover().and_then(IntervalClock::checked_interval);
        let next = holdover.checked_interval()?;
        if let Ok(previous) = previous {
            if previous.latest_ms() < next.earliest_ms()
                || next.latest_ms() < previous.earliest_ms()
            {
                return Err(DecisionTimeError::ClockDiscontinuity);
            }
        }
        // Expiry ends use of the old holdover without clearing either published bound.
        state.publish(next)?;
        state.holdover = Some(holdover);
        Ok(())
    }
}

pub struct Poller {
    servers: [Server; 3],
    policy: MeasurementPolicy,
    refresh: Duration,
    elapsed: Arc<dyn ElapsedClock>,
    clock: Arc<AuthenticatedClock>,
}

#[derive(Debug, thiserror::Error)]
pub enum PollError {
    #[error("invalid authenticated time configuration: {0}")]
    Config(&'static str),
    #[error(transparent)]
    Local(#[from] LocalTimeError),
    #[error("time transport unavailable")]
    Transport(#[from] io::Error),
    #[error("time response deadline exceeded")]
    Deadline(#[from] tokio::time::error::Elapsed),
    #[error(transparent)]
    Invalid(#[from] RoughtimeError),
    #[error(transparent)]
    Clock(#[from] DecisionTimeError),
}

impl PollError {
    // Only fixed reasons belong in routine service logs. Keep observation
    // bounds and detailed source errors available to the local caller.
    fn diagnostic(&self) -> &'static str {
        match self {
            Self::Config(_) => "invalid time configuration",
            Self::Local(_) => "local time unavailable",
            Self::Transport(_) => "time transport unavailable",
            Self::Deadline(_) => "time response deadline exceeded",
            Self::Invalid(RoughtimeError::CausalOrder) => "contradictory authenticated time order",
            Self::Invalid(_) => "invalid time measurement",
            Self::Clock(error) => match error {
                DecisionTimeError::Regression { .. } => "decision clock regressed",
                DecisionTimeError::Expired { .. } => "decision authority expired",
                DecisionTimeError::ClockDiscontinuity => "clock discontinuity",
                DecisionTimeError::InvalidInterval => "invalid time interval",
                DecisionTimeError::IntervalUnsupported => "point clock required",
                DecisionTimeError::HoldoverUnavailable => "time holdover unavailable",
            },
        }
    }
}

impl Poller {
    pub fn new(config: Config) -> Result<Self, PollError> {
        let refresh = Duration::from_millis(config.refresh_ms.get());
        if refresh < INITIAL_RETRY
            || refresh > MAX_RETRY
            || config.refresh_ms >= config.max_holdover_ms
            || config.max_round_trip_ms >= config.refresh_ms
        {
            return Err(PollError::Config("refresh or holdover bounds"));
        }
        let [first, second, third] = config.servers;
        let servers = [
            parse_server(first)?,
            parse_server(second)?,
            parse_server(third)?,
        ];
        for (i, server) in servers.iter().enumerate() {
            if servers[..i]
                .iter()
                .any(|other| other.address == server.address)
            {
                return Err(PollError::Config("duplicate server address"));
            }
        }
        let policy = MeasurementPolicy {
            max_round_trip_ms: config.max_round_trip_ms,
            max_radius_seconds: config.max_radius_seconds,
            holdover: HoldoverPolicy {
                max_elapsed_ms: config.max_holdover_ms,
                max_width_ms: config.max_uncertainty_ms,
                max_drift_ppm: config.max_drift_ppm,
            },
        };
        let elapsed = boot_elapsed_clock()?;
        RoughtimeMeasurement::new(servers.map(|server| server.key), elapsed.clone(), policy)?;
        Ok(Self {
            servers,
            policy,
            refresh,
            elapsed,
            clock: Arc::new(AuthenticatedClock::default()),
        })
    }

    pub fn clock(&self) -> Arc<AuthenticatedClock> {
        self.clock.clone()
    }

    async fn measure(&self) -> Result<RoughtimeHoldover, PollError> {
        // Uniformly choose among the six orders. Use that order in both rounds.
        let order = loop {
            let value = entropy()?[0];
            if value < 252 {
                break usize::from(value % 6);
            }
        };
        let mut servers = self.servers;
        servers.rotate_left(order / 2);
        if order % 2 == 1 {
            servers.swap(1, 2);
        }
        let mut measurement = RoughtimeMeasurement::new(
            servers.map(|server| server.key),
            self.elapsed.clone(),
            self.policy,
        )?;
        let deadline = Duration::from_millis(self.policy.max_round_trip_ms.get());
        for _ in 0..2 * servers.len() {
            let pending = measurement.begin(*entropy()?)?;
            let address = servers[pending.source_index()].address;
            let mut packet = [0; MAX_RESPONSE_BYTES];
            let size =
                tokio::time::timeout(deadline, exchange(address, pending.request(), &mut packet))
                    .await??;
            measurement = pending.accept(&packet[..size])?;
        }
        Ok(measurement.finish()?)
    }

    pub async fn refresh(&self) -> Result<(), PollError> {
        Ok(self.clock.renew(self.measure().await?)?)
    }
}

pub async fn run(poller: Option<Poller>) -> io::Result<()> {
    let Some(poller) = poller else {
        return Ok(());
    };
    if poller.clock.checked_interval().is_ok() {
        tokio::time::sleep(poller.refresh).await;
    }
    let mut failed = false;
    let mut retry = INITIAL_RETRY;
    loop {
        let delay = match poller.refresh().await {
            Ok(()) => {
                if failed {
                    eprintln!("authenticated time refresh recovered");
                    failed = false;
                }
                retry = INITIAL_RETRY;
                poller.refresh
            }
            Err(error) => {
                if !failed || matches!(error, PollError::Invalid(RoughtimeError::CausalOrder)) {
                    // Packet contents and Site source addresses are private configuration.
                    eprintln!("authenticated time refresh failed: {}", error.diagnostic());
                    failed = true;
                }
                let delay = retry;
                retry = (retry + retry / 2).min(MAX_RETRY);
                delay
            }
        };
        tokio::time::sleep(delay).await;
    }
}

async fn exchange(
    address: SocketAddr,
    request: &[u8],
    packet: &mut [u8; MAX_RESPONSE_BYTES],
) -> Result<usize, PollError> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(request).await?;
    let mut header = [0; HEADER_BYTES];
    stream.read_exact(&mut header).await?;
    let size = HEADER_BYTES + response_body_length(&header)?;
    packet[..HEADER_BYTES].copy_from_slice(&header);
    stream.read_exact(&mut packet[HEADER_BYTES..size]).await?;
    Ok(size)
}

fn time_server_key<'de, D: serde::Deserializer<'de>>(de: D) -> Result<[u8; 32], D::Error> {
    struct KeyVisitor;

    impl serde::de::Visitor<'_> for KeyVisitor {
        type Value = [u8; 32];

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a 64-character hexadecimal time server key")
        }

        fn visit_str<E: serde::de::Error>(self, encoded: &str) -> Result<Self::Value, E> {
            let mut key = [0; 32];
            hex::decode_to_slice(encoded, &mut key).map_err(E::custom)?;
            Ok(key)
        }
    }

    de.deserialize_str(KeyVisitor)
}

fn parse_server(config: ServerConfig) -> Result<Server, PollError> {
    if config.tcp_address.port() == 0
        || config.tcp_address.ip().is_unspecified()
        || config.tcp_address.ip().is_multicast()
    {
        return Err(PollError::Config("invalid server address"));
    }
    Ok(Server {
        address: config.tcp_address,
        key: config.public_key,
    })
}

fn entropy() -> io::Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| io::Error::other("system entropy unavailable"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::roughtime::RoughtimeAnchor;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn routine_refresh_diagnostics_exclude_clock_samples_and_source_details() {
        let regression = PollError::Clock(DecisionTimeError::Regression {
            now: 123,
            last: 456,
        });
        let expired = PollError::Clock(DecisionTimeError::Expired {
            now: 456,
            valid_until: 123,
        });
        assert_eq!(regression.diagnostic(), "decision clock regressed");
        assert_eq!(expired.diagnostic(), "decision authority expired");
        let source = PollError::Transport(io::Error::other("private.example"));
        assert_eq!(source.diagnostic(), "time transport unavailable");
        let causal = PollError::Invalid(RoughtimeError::CausalOrder);
        assert_eq!(
            causal.diagnostic(),
            "contradictory authenticated time order"
        );
    }

    #[derive(Debug, Default)]
    struct BootClock(AtomicU64);

    impl ElapsedClock for BootClock {
        fn elapsed_ms(&self) -> Option<u64> {
            Some(self.0.load(Ordering::Relaxed))
        }
    }

    fn holdover(boot: &Arc<BootClock>, earliest: u64, latest: u64) -> RoughtimeHoldover {
        let received_at_ms = boot.elapsed_ms().unwrap();
        RoughtimeHoldover::from_trusted_anchor(
            RoughtimeAnchor {
                received: TimeInterval::new(earliest, latest).unwrap(),
                received_at_ms,
                oldest_at_ms: received_at_ms,
                policy: HoldoverPolicy {
                    max_elapsed_ms: NonZeroU64::new(100).unwrap(),
                    max_width_ms: NonZeroU64::new(100).unwrap(),
                    max_drift_ppm: 0,
                },
            },
            boot.clone(),
        )
        .unwrap()
    }

    #[test]
    fn expiry_retains_both_published_bounds_until_time_recovers() {
        let boot = Arc::new(BootClock::default());
        let clock = AuthenticatedClock::default();
        clock.renew(holdover(&boot, 1_000, 1_020)).unwrap();

        boot.0.store(40, Ordering::Relaxed);
        let published = clock.checked_interval().unwrap();
        assert_eq!(published, TimeInterval::new(1_039, 1_061).unwrap());

        boot.0.store(100, Ordering::Relaxed);
        assert_eq!(
            clock.checked_interval(),
            Err(DecisionTimeError::HoldoverUnavailable)
        );
        // Both replacements overlap the last published sample and advance one bound.
        assert_eq!(
            clock.renew(holdover(&boot, 1_038, 1_062)),
            Err(DecisionTimeError::Regression {
                now: 1_038,
                last: 1_039,
            })
        );
        assert_eq!(
            clock.renew(holdover(&boot, 1_040, 1_059)),
            Err(DecisionTimeError::Regression {
                now: 1_060,
                last: 1_061,
            })
        );
        assert_eq!(
            clock.checked_interval(),
            Err(DecisionTimeError::HoldoverUnavailable)
        );

        clock.renew(holdover(&boot, 1_100, 1_120)).unwrap();
        assert_eq!(clock.checked_interval(), TimeInterval::new(1_100, 1_121));
    }

    #[test]
    fn refresh_must_overlap_live_holdover() {
        let boot = Arc::new(BootClock::default());
        let clock = AuthenticatedClock::default();
        clock.renew(holdover(&boot, 1_000, 1_020)).unwrap();
        boot.0.store(40, Ordering::Relaxed);

        assert_eq!(
            clock.renew(holdover(&boot, 1_062, 1_080)),
            Err(DecisionTimeError::ClockDiscontinuity)
        );
        assert_eq!(clock.checked_interval(), TimeInterval::new(1_039, 1_061));
        clock.renew(holdover(&boot, 1_060, 1_080)).unwrap();
        assert_eq!(clock.checked_interval(), TimeInterval::new(1_060, 1_081));
    }
}
