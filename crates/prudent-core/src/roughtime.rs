//! RFC 10049 version-1 probes and chained time measurements.
//! Entropy, transport, elapsed time and source selection belong to the caller.

pub use crate::clock::TimeInterval;
use crate::clock::{DecisionTimeError, ElapsedClock, IntervalClock};
use alloc::{sync::Arc, vec::Vec};
use core::{
    num::{NonZeroU32, NonZeroU64},
    sync::atomic::{AtomicU64, Ordering},
};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

const MAGIC: &[u8; 8] = b"ROUGHTIM";
pub const HEADER_BYTES: usize = 12;
const REQUEST_MESSAGE_BYTES: usize = 1024;
const REQUEST_BYTES: usize = HEADER_BYTES + REQUEST_MESSAGE_BYTES;
pub const MAX_RESPONSE_BYTES: usize = REQUEST_BYTES;
const VERSION: u32 = 1;
const MAX_PATH_NODES: usize = 32;
const MAX_VERSIONS: usize = 32;
const HASH_BYTES: usize = 32;
const MEASUREMENT_SOURCES: usize = 3;
const MEASUREMENT_PROBES: usize = 2 * MEASUREMENT_SOURCES;
const DELEGATION_CONTEXT: &[u8] = b"Roughtime v1 delegation signature\0";
const RESPONSE_CONTEXT: &[u8] = b"Roughtime v1 response signature\0";

type Tag = [u8; 4];

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoughtimeError {
    #[error("invalid Roughtime server key")]
    ServerKey,
    #[error("invalid Roughtime packet header or length")]
    Packet,
    #[error("invalid Roughtime message")]
    Message,
    #[error("missing or invalid Roughtime field {0}")]
    Field(&'static str),
    #[error("unsupported Roughtime response version")]
    Version,
    #[error("Roughtime response does not match the outstanding request")]
    RequestBinding,
    #[error("invalid Roughtime delegation or signing interval")]
    Delegation,
    #[error("invalid Roughtime response signature")]
    Signature,
    #[error("Roughtime observation exceeds its permitted delay or uncertainty")]
    ObservationBounds,
    #[error("Roughtime measurement requires distinct server keys")]
    DuplicateServer,
    #[error("invalid Roughtime measurement state")]
    MeasurementState,
    #[error("Roughtime elapsed time is unavailable or exceeds policy")]
    ElapsedTime,
    #[error("authenticated Roughtime responses contradict their causal order")]
    CausalOrder,
}

/// Bounds asserted by the pinned source and projected to packet receipt.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoughtimeObservation {
    processing: TimeInterval,
    received: TimeInterval,
}

impl RoughtimeObservation {
    pub const fn processing(self) -> TimeInterval {
        self.processing
    }

    pub const fn received(self) -> TimeInterval {
        self.received
    }
}

/// Site-approved limits on propagation of a received observation.
#[derive(Debug, Clone, Copy)]
pub struct HoldoverPolicy {
    pub max_elapsed_ms: NonZeroU64,
    pub max_width_ms: NonZeroU64,
    pub max_drift_ppm: u32,
}

/// The original observation and limits shared over a trusted same-host channel.
#[derive(Debug, Clone, Copy)]
pub struct RoughtimeAnchor {
    pub received: TimeInterval,
    pub received_at_ms: u64,
    pub oldest_at_ms: u64,
    pub policy: HoldoverPolicy,
}

/// Process-local propagation of an authenticated Roughtime observation.
/// The injected elapsed clock must include suspend or reject such gaps.
#[derive(Debug)]
pub struct RoughtimeHoldover {
    received: TimeInterval,
    received_at_ms: u64,
    oldest_at_ms: u64,
    last_elapsed_ms: AtomicU64,
    elapsed: Arc<dyn ElapsedClock>,
    policy: HoldoverPolicy,
}

impl RoughtimeHoldover {
    /// `received_at_ms` is the reading from the same elapsed clock when the
    /// last byte of the authenticated response arrived.
    pub fn new(
        observation: RoughtimeObservation,
        received_at_ms: u64,
        elapsed: Arc<dyn ElapsedClock>,
        policy: HoldoverPolicy,
    ) -> Result<Self, DecisionTimeError> {
        Self::from_received(
            observation.received(),
            received_at_ms,
            received_at_ms,
            elapsed,
            policy,
        )
    }

    /// Export the original age and uncertainty together with the interval sampled
    /// to establish that the evidence is still usable.
    pub fn trusted_anchor(&self) -> Result<(RoughtimeAnchor, TimeInterval), DecisionTimeError> {
        let interval = self.checked_interval()?;
        Ok((
            RoughtimeAnchor {
                received: self.received,
                received_at_ms: self.received_at_ms,
                oldest_at_ms: self.oldest_at_ms,
                policy: self.policy,
            },
            interval,
        ))
    }

    /// Reconstruct holdover from an authenticated local publisher using the
    /// same elapsed clock and boot. The caller authenticates that boundary.
    pub fn from_trusted_anchor(
        anchor: RoughtimeAnchor,
        elapsed: Arc<dyn ElapsedClock>,
    ) -> Result<Self, DecisionTimeError> {
        Self::from_received(
            anchor.received,
            anchor.received_at_ms,
            anchor.oldest_at_ms,
            elapsed,
            anchor.policy,
        )
    }

    fn from_received(
        received: TimeInterval,
        received_at_ms: u64,
        oldest_at_ms: u64,
        elapsed: Arc<dyn ElapsedClock>,
        policy: HoldoverPolicy,
    ) -> Result<Self, DecisionTimeError> {
        if oldest_at_ms > received_at_ms {
            return Err(DecisionTimeError::HoldoverUnavailable);
        }
        let holdover = Self {
            received,
            received_at_ms,
            oldest_at_ms,
            last_elapsed_ms: AtomicU64::new(received_at_ms),
            elapsed,
            policy,
        };
        holdover.checked_interval()?;
        Ok(holdover)
    }

    /// Require the observation to remain usable through a later boot-clock
    /// reading, and return the interval for the current reading.
    pub fn checked_interval_with_margin(
        &self,
        margin_ms: u64,
    ) -> Result<TimeInterval, DecisionTimeError> {
        let unavailable = DecisionTimeError::HoldoverUnavailable;
        let floor = self.last_elapsed_ms.load(Ordering::SeqCst);
        let now = self.elapsed.elapsed_ms().ok_or(unavailable)?;
        if now < floor {
            return Err(unavailable);
        }
        // Retain an observed expiry across later decisions based on this anchor.
        let now = self
            .last_elapsed_ms
            .fetch_max(now, Ordering::SeqCst)
            .max(now);
        if margin_ms != 0 {
            self.project(now.checked_add(margin_ms).ok_or(unavailable)?)?;
        }
        self.project(now)
    }

    fn project(&self, now: u64) -> Result<TimeInterval, DecisionTimeError> {
        let unavailable = DecisionTimeError::HoldoverUnavailable;
        let (_, oldest_age) = elapsed_bounds(now - self.oldest_at_ms, self.policy.max_drift_ppm)
            .ok_or(unavailable)?;
        if oldest_age > self.policy.max_elapsed_ms.get() {
            return Err(unavailable);
        }
        let interval = project_received(self.received, now - self.received_at_ms, self.policy)
            .ok_or(unavailable)?;
        if interval.latest_ms() - interval.earliest_ms() > self.policy.max_width_ms.get() {
            return Err(unavailable);
        }
        Ok(interval)
    }
}

impl IntervalClock for RoughtimeHoldover {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        self.checked_interval_with_margin(0)
    }
}

fn elapsed_bounds(measured_ms: u64, drift_ppm: u32) -> Option<(u64, u64)> {
    // Include the resolution error of whole-millisecond readings at both ends.
    let ppm = u128::from(drift_ppm);
    let scale = 1_000_000u128;
    if ppm >= scale {
        return None;
    }
    let lower = (u128::from(measured_ms.saturating_sub(1)) * scale) / (scale + ppm);
    let upper = ((u128::from(measured_ms) + 1) * scale).div_ceil(scale - ppm);
    Some((lower as u64, u64::try_from(upper).ok()?))
}

fn project_received(
    interval: TimeInterval,
    measured_ms: u64,
    policy: HoldoverPolicy,
) -> Option<TimeInterval> {
    let (lower, upper) = elapsed_bounds(measured_ms, policy.max_drift_ppm)?;
    TimeInterval::new(
        interval.earliest_ms().checked_add(lower)?,
        interval.latest_ms().checked_add(upper)?,
    )
    .ok()
}

/// Limits for each probe and for the aggregate time evidence.
#[derive(Debug, Clone, Copy)]
pub struct MeasurementPolicy {
    pub max_round_trip_ms: NonZeroU64,
    pub max_radius_seconds: NonZeroU32,
    pub holdover: HoldoverPolicy,
}

/// Two sequential rounds through the same three pinned server keys.
/// The caller selects the ordered set of independently operated servers
/// and supplies fresh entropy for every probe.
pub struct RoughtimeMeasurement {
    servers: [[u8; 32]; MEASUREMENT_SOURCES],
    policy: MeasurementPolicy,
    elapsed: Arc<dyn ElapsedClock>,
    received: Vec<(TimeInterval, u64)>,
    previous_response_hash: Option<Sha512>,
    latest_processing_start_ms: u64,
}

impl RoughtimeMeasurement {
    pub fn new(
        servers: [[u8; 32]; MEASUREMENT_SOURCES],
        elapsed: Arc<dyn ElapsedClock>,
        policy: MeasurementPolicy,
    ) -> Result<Self, RoughtimeError> {
        let [first, second, third] = servers;
        if first == second || first == third || second == third {
            return Err(RoughtimeError::DuplicateServer);
        }
        for key in &servers {
            parse_server_key(key)?;
        }
        elapsed_bounds(0, policy.holdover.max_drift_ppm).ok_or(RoughtimeError::ElapsedTime)?;
        Ok(Self {
            servers,
            policy,
            elapsed,
            received: Vec::with_capacity(MEASUREMENT_PROBES),
            previous_response_hash: None,
            latest_processing_start_ms: 0,
        })
    }

    /// Call immediately before sending the request. The pending probe must
    /// authenticate a response before the measurement can advance.
    pub fn begin(
        mut self,
        fresh_entropy: [u8; 32],
    ) -> Result<PendingRoughtimeProbe, RoughtimeError> {
        if self.received.len() == MEASUREMENT_PROBES {
            return Err(RoughtimeError::MeasurementState);
        }
        let source_index = self.received.len() % MEASUREMENT_SOURCES;
        let nonce = self
            .previous_response_hash
            .take()
            .map_or(fresh_entropy, |mut hash| {
                hash.update(fresh_entropy);
                truncate_hash(hash)
            });
        let probe = RoughtimeProbe::new(self.servers[source_index], nonce)?;
        let started_at_ms = self
            .elapsed
            .elapsed_ms()
            .ok_or(RoughtimeError::ElapsedTime)?;
        if self
            .received
            .last()
            .is_some_and(|&(_, at)| started_at_ms < at)
        {
            return Err(RoughtimeError::ElapsedTime);
        }
        Ok(PendingRoughtimeProbe {
            measurement: self,
            probe,
            source_index,
            started_at_ms,
        })
    }

    /// Enclose all six intervals at the final receipt instant. This keeps
    /// the true time inside the result if at least one source was honest
    /// and the elapsed clock met its configured error bound.
    pub fn finish(self) -> Result<RoughtimeHoldover, RoughtimeError> {
        let observations: &[(TimeInterval, u64); MEASUREMENT_PROBES] = self
            .received
            .as_slice()
            .try_into()
            .map_err(|_| RoughtimeError::MeasurementState)?;
        let oldest_at_ms = observations[0].1;
        let (last, received_at_ms) = observations[MEASUREMENT_PROBES - 1];
        let mut earliest = last.earliest_ms();
        let mut latest = last.latest_ms();
        for &(bounds, at) in &observations[..MEASUREMENT_PROBES - 1] {
            let projected = project_received(bounds, received_at_ms - at, self.policy.holdover)
                .ok_or(RoughtimeError::ElapsedTime)?;
            earliest = earliest.min(projected.earliest_ms());
            latest = latest.max(projected.latest_ms());
        }
        let received =
            TimeInterval::new(earliest, latest).map_err(|_| RoughtimeError::ObservationBounds)?;
        RoughtimeHoldover::from_received(
            received,
            received_at_ms,
            oldest_at_ms,
            self.elapsed,
            self.policy.holdover,
        )
        .map_err(|_| RoughtimeError::ObservationBounds)
    }
}

pub struct PendingRoughtimeProbe {
    measurement: RoughtimeMeasurement,
    probe: RoughtimeProbe,
    source_index: usize,
    started_at_ms: u64,
}

impl PendingRoughtimeProbe {
    pub const fn source_index(&self) -> usize {
        self.source_index
    }

    pub fn request(&self) -> &[u8] {
        self.probe.request()
    }

    /// Call as soon as the complete response has arrived. Validation failure
    /// consumes the pending measurement.
    pub fn accept(self, response: &[u8]) -> Result<RoughtimeMeasurement, RoughtimeError> {
        let mut measurement = self.measurement;
        let received_at_ms = measurement
            .elapsed
            .elapsed_ms()
            .filter(|time| *time >= self.started_at_ms)
            .ok_or(RoughtimeError::ElapsedTime)?;
        let (_, round_trip_ms) = elapsed_bounds(
            received_at_ms - self.started_at_ms,
            measurement.policy.holdover.max_drift_ppm,
        )
        .ok_or(RoughtimeError::ElapsedTime)?;
        let observation = self.probe.verify(
            response,
            round_trip_ms,
            measurement.policy.max_round_trip_ms,
            measurement.policy.max_radius_seconds,
        )?;
        let processing = observation.processing();
        if processing.latest_ms() < measurement.latest_processing_start_ms {
            return Err(RoughtimeError::CausalOrder);
        }
        measurement.latest_processing_start_ms = measurement
            .latest_processing_start_ms
            .max(processing.earliest_ms());
        measurement
            .received
            .push((observation.received(), received_at_ms));
        measurement.previous_response_hash = Some(Sha512::new().chain_update(response));
        Ok(measurement)
    }
}

/// A single outstanding request. Supply a freshly generated 32-byte nonce for
/// every probe, including retries. No time or randomness is read internally.
pub struct RoughtimeProbe {
    packet: [u8; REQUEST_BYTES],
    nonce: [u8; 32],
    server_key: VerifyingKey,
}

impl RoughtimeProbe {
    pub fn new(server_key: [u8; 32], nonce: [u8; 32]) -> Result<Self, RoughtimeError> {
        let key = parse_server_key(&server_key)?;
        let server_id = hash(&[&[0xff], &server_key]);
        // Tags are ordered by their little-endian numeric values.
        let fields: [(Tag, &[u8]); 4] = [
            (*b"VER\0", &VERSION.to_le_bytes()),
            (*b"SRV\0", &server_id),
            (*b"NONC", &nonce),
            (*b"TYPE", &0u32.to_le_bytes()),
        ];
        let mut packet = [0; REQUEST_BYTES];
        packet[..MAGIC.len()].copy_from_slice(MAGIC);
        packet[MAGIC.len()..HEADER_BYTES]
            .copy_from_slice(&(REQUEST_MESSAGE_BYTES as u32).to_le_bytes());

        let message = &mut packet[HEADER_BYTES..];
        let count = fields.len() + 1; // Final ZZZZ field fills the zeroed padding.
        let header = count * 8;
        message[..4].copy_from_slice(&(count as u32).to_le_bytes());
        let mut offset = 0;
        for (index, (tag, value)) in fields.iter().enumerate() {
            set_tag(message, count, index, *tag, offset);
            message[header + offset..header + offset + value.len()].copy_from_slice(value);
            offset += value.len();
        }
        set_tag(message, count, count - 1, *b"ZZZZ", offset);
        Ok(Self {
            packet,
            nonce,
            server_key: key,
        })
    }

    pub fn request(&self) -> &[u8] {
        &self.packet
    }

    /// `round_trip_ms` is a conservative upper bound measured by the caller
    /// between sending this request and receiving this response.
    pub fn verify(
        self,
        response: &[u8],
        round_trip_ms: u64,
        max_round_trip_ms: NonZeroU64,
        max_radius_seconds: NonZeroU32,
    ) -> Result<RoughtimeObservation, RoughtimeError> {
        if round_trip_ms > max_round_trip_ms.get() {
            return Err(RoughtimeError::ObservationBounds);
        }

        let response = response_message(response)?;
        if read_u32(response.field(b"TYPE", "TYPE")?)? != 1 {
            return Err(RoughtimeError::Field("TYPE"));
        }
        if response.field(b"NONC", "NONC")? != self.nonce {
            return Err(RoughtimeError::RequestBinding);
        }

        let certificate = Message::parse(response.field(b"CERT", "CERT")?)?;
        let delegation_wire = certificate.field(b"DELE", "DELE")?;
        check_signature(
            &self.server_key,
            certificate.field(b"SIG\0", "CERT.SIG")?,
            DELEGATION_CONTEXT,
            delegation_wire,
        )
        .map_err(|_| RoughtimeError::Delegation)?;

        let delegation = Message::parse(delegation_wire)?;
        let delegated = fixed(delegation.field(b"PUBK", "PUBK")?, "PUBK")?;
        let delegated =
            VerifyingKey::from_bytes(delegated).map_err(|_| RoughtimeError::Delegation)?;

        let signed_wire = response.field(b"SREP", "SREP")?;
        check_signature(
            &delegated,
            response.field(b"SIG\0", "SIG")?,
            RESPONSE_CONTEXT,
            signed_wire,
        )?;
        let signed = Message::parse(signed_wire)?;
        check_versions(&signed)?;

        let midpoint = read_u64(signed.field(b"MIDP", "MIDP")?)?;
        let first = read_u64(delegation.field(b"MINT", "MINT")?)?;
        let last = read_u64(delegation.field(b"MAXT", "MAXT")?)?;
        if !(first..=last).contains(&midpoint) {
            return Err(RoughtimeError::Delegation);
        }

        let radius = read_u32(signed.field(b"RADI", "RADI")?)?;
        if radius == 0 || radius > max_radius_seconds.get() {
            return Err(RoughtimeError::ObservationBounds);
        }

        check_inclusion(
            &self.packet,
            response.field(b"PATH", "PATH")?,
            read_u32(response.field(b"INDX", "INDX")?)?,
            signed.field(b"ROOT", "ROOT")?,
        )?;

        let earliest_ms = midpoint
            .checked_sub(u64::from(radius))
            .and_then(|seconds| seconds.checked_mul(1000))
            .ok_or(RoughtimeError::ObservationBounds)?;
        let latest_ms = midpoint
            .checked_add(u64::from(radius))
            .and_then(|seconds| seconds.checked_mul(1000))
            .ok_or(RoughtimeError::ObservationBounds)?;
        let arrival_latest_ms = latest_ms
            .checked_add(round_trip_ms)
            .ok_or(RoughtimeError::ObservationBounds)?;
        Ok(RoughtimeObservation {
            processing: TimeInterval::new(earliest_ms, latest_ms)
                .map_err(|_| RoughtimeError::ObservationBounds)?,
            received: TimeInterval::new(earliest_ms, arrival_latest_ms)
                .map_err(|_| RoughtimeError::ObservationBounds)?,
        })
    }
}

fn parse_server_key(key: &[u8; 32]) -> Result<VerifyingKey, RoughtimeError> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| RoughtimeError::ServerKey)?;
    if key.is_weak() {
        return Err(RoughtimeError::ServerKey);
    }
    Ok(key)
}

fn set_tag(message: &mut [u8], count: usize, index: usize, tag: Tag, offset: usize) {
    if index > 0 {
        message[index * 4..index * 4 + 4].copy_from_slice(&(offset as u32).to_le_bytes());
    }
    let tag_start = (count + index) * 4;
    message[tag_start..tag_start + 4].copy_from_slice(&tag);
}

/// Bounded response body length for reading a frame from a TCP stream.
pub fn response_body_length(header: &[u8; HEADER_BYTES]) -> Result<usize, RoughtimeError> {
    if !header.starts_with(MAGIC) {
        return Err(RoughtimeError::Packet);
    }
    let length = read_u32(&header[MAGIC.len()..])? as usize;
    if !(8..=MAX_RESPONSE_BYTES - HEADER_BYTES).contains(&length) {
        return Err(RoughtimeError::Packet);
    }
    Ok(length)
}

fn response_message(packet: &[u8]) -> Result<Message<'_>, RoughtimeError> {
    let (header, body) = packet
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(RoughtimeError::Packet)?;
    if response_body_length(header)? != body.len() {
        return Err(RoughtimeError::Packet);
    }
    Message::parse(body)
}

struct Message<'a> {
    offsets: &'a [u8],
    tags: &'a [u8],
    values: &'a [u8],
}

impl<'a> Message<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, RoughtimeError> {
        let count = usize::try_from(read_u32(bytes.get(..4).ok_or(RoughtimeError::Message)?)?)
            .map_err(|_| RoughtimeError::Message)?;
        if count == 0 || count > bytes.len() / 8 {
            return Err(RoughtimeError::Message);
        }

        let (header, values) = bytes.split_at(count * 8);
        let (offsets, tags) = header.split_at(count * 4);
        let mut previous_offset = 0;
        for offset in offsets[4..].chunks_exact(4) {
            let offset = usize::try_from(read_u32(offset)?).map_err(|_| RoughtimeError::Message)?;
            if offset % 4 != 0 || offset < previous_offset || offset > values.len() {
                return Err(RoughtimeError::Message);
            }
            previous_offset = offset;
        }
        let mut previous_tag = 0;
        for tag in tags.chunks_exact(4) {
            let prefix = tag
                .iter()
                .take_while(|byte| byte.is_ascii_uppercase())
                .count();
            let number = read_u32(tag)?;
            if prefix == 0 || tag[prefix..].iter().any(|byte| *byte != 0) || number <= previous_tag
            {
                return Err(RoughtimeError::Message);
            }
            previous_tag = number;
        }
        Ok(Self {
            offsets,
            tags,
            values,
        })
    }

    fn field(&self, tag: &Tag, name: &'static str) -> Result<&'a [u8], RoughtimeError> {
        let index = self
            .tags
            .chunks_exact(4)
            .position(|candidate| candidate == tag)
            .ok_or(RoughtimeError::Field(name))?;
        let start = self.offset(index)?;
        let end = if index + 1 == self.tags.len() / 4 {
            self.values.len()
        } else {
            self.offset(index + 1)?
        };
        Ok(&self.values[start..end])
    }

    fn offset(&self, index: usize) -> Result<usize, RoughtimeError> {
        if index == 0 {
            return Ok(0);
        }
        usize::try_from(read_u32(&self.offsets[index * 4..index * 4 + 4])?)
            .map_err(|_| RoughtimeError::Message)
    }
}

fn check_versions(message: &Message<'_>) -> Result<(), RoughtimeError> {
    if read_u32(message.field(b"VER\0", "VER")?)? != VERSION {
        return Err(RoughtimeError::Version);
    }
    let supported = message.field(b"VERS", "VERS")?;
    let versions = supported.chunks_exact(4);
    if !versions.remainder().is_empty() || versions.len() > MAX_VERSIONS {
        return Err(RoughtimeError::Version);
    }
    let mut previous = None;
    let mut contains_version = false;
    for field in versions {
        let next = read_u32(field)?;
        if previous.is_some_and(|previous| previous >= next) {
            return Err(RoughtimeError::Version);
        }
        contains_version |= next == VERSION;
        previous = Some(next);
    }
    if !contains_version {
        return Err(RoughtimeError::Version);
    }
    Ok(())
}

fn check_inclusion(
    request: &[u8],
    path: &[u8],
    mut index: u32,
    root: &[u8],
) -> Result<(), RoughtimeError> {
    let nodes = path.chunks_exact(HASH_BYTES);
    if !nodes.remainder().is_empty() || nodes.len() > MAX_PATH_NODES {
        return Err(RoughtimeError::Field("PATH"));
    }
    let mut node = hash(&[&[0], request]);
    for sibling in nodes {
        node = if index & 1 == 0 {
            hash(&[&[1], &node, sibling])
        } else {
            hash(&[&[1], sibling, &node])
        };
        index >>= 1;
    }
    if index != 0 || node != *fixed(root, "ROOT")? {
        return Err(RoughtimeError::RequestBinding);
    }
    Ok(())
}

fn check_signature(
    key: &VerifyingKey,
    signature: &[u8],
    context: &[u8],
    wire: &[u8],
) -> Result<(), RoughtimeError> {
    let signature = Signature::from_bytes(fixed(signature, "SIG")?);
    let mut signed = Vec::with_capacity(context.len() + wire.len());
    signed.extend_from_slice(context);
    signed.extend_from_slice(wire);
    key.verify_strict(&signed, &signature)
        .map_err(|_| RoughtimeError::Signature)
}

fn hash(parts: &[&[u8]]) -> [u8; HASH_BYTES] {
    let mut context = Sha512::new();
    for part in parts {
        context.update(part);
    }
    truncate_hash(context)
}

fn truncate_hash(hash: Sha512) -> [u8; HASH_BYTES] {
    let mut result = [0; HASH_BYTES];
    result.copy_from_slice(&hash.finalize()[..HASH_BYTES]);
    result
}

fn read_u32(bytes: &[u8]) -> Result<u32, RoughtimeError> {
    Ok(u32::from_le_bytes(*fixed(bytes, "uint32")?))
}

fn read_u64(bytes: &[u8]) -> Result<u64, RoughtimeError> {
    Ok(u64::from_le_bytes(*fixed(bytes, "uint64")?))
}

fn fixed<'a, const N: usize>(
    bytes: &'a [u8],
    name: &'static str,
) -> Result<&'a [u8; N], RoughtimeError> {
    bytes.try_into().map_err(|_| RoughtimeError::Field(name))
}
