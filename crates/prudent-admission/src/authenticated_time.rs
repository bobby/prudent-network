//! Site-configured Roughtime polling for an admission authority.

use std::{
    io,
    net::SocketAddr,
    num::{NonZeroU32, NonZeroU64},
    sync::{Arc, RwLock},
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
pub struct AuthenticatedClock(RwLock<Option<RoughtimeHoldover>>);

impl IntervalClock for AuthenticatedClock {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        let unavailable = DecisionTimeError::HoldoverUnavailable;
        self.0
            .read()
            .map_err(|_| unavailable)?
            .as_ref()
            .ok_or(unavailable)?
            .checked_interval()
    }
}

impl AuthenticatedClock {
    pub fn observation(&self) -> Result<LocalTimeObservation, LocalTimeError> {
        let unavailable = DecisionTimeError::HoldoverUnavailable;
        let source = self.0.read().map_err(|_| unavailable)?;
        LocalTimeObservation::from_anchor(source.as_ref().ok_or(unavailable)?.trusted_anchor()?)
    }

    fn renew(&self, holdover: RoughtimeHoldover) -> Result<(), DecisionTimeError> {
        let unavailable = DecisionTimeError::HoldoverUnavailable;
        let mut current = self.0.write().map_err(|_| unavailable)?;
        if let Some(previous) = current.as_ref().and_then(|old| old.checked_interval().ok()) {
            let next = holdover.checked_interval()?;
            if previous.latest_ms() < next.earliest_ms()
                || next.latest_ms() < previous.earliest_ms()
            {
                return Err(DecisionTimeError::ClockDiscontinuity);
            }
        }
        *current = Some(holdover);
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
                    eprintln!("authenticated time refresh failed: {error}");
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
