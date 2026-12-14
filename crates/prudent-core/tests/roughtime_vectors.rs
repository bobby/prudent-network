//! Independent OpenSSL witnesses for RFC 10049 probes.
#![cfg(feature = "crypto")]

use core::num::{NonZeroU32, NonZeroU64};
use prudent_core::{
    clock::{Clock, DecisionTime, DecisionTimeError, ElapsedClock, FixedClock, IntervalClock},
    roughtime::{
        HoldoverPolicy, MeasurementPolicy, RoughtimeError, RoughtimeHoldover, RoughtimeMeasurement,
        RoughtimeObservation, RoughtimeProbe,
    },
};
use std::sync::Arc;

#[derive(Debug)]
struct Elapsed(FixedClock);

impl ElapsedClock for Elapsed {
    fn elapsed_ms(&self) -> Option<u64> {
        Some(self.0.now_ms())
    }
}

const SERVER: &[u8; 32] = include_bytes!("../../../spec/vectors/roughtime/server-key.bin");
const REQUEST: &[u8] = include_bytes!("../../../spec/vectors/roughtime/request.bin");
const RESPONSE: &[u8] = include_bytes!("../../../spec/vectors/roughtime/single-leaf.bin");
const PATH_RESPONSE: &[u8] = include_bytes!("../../../spec/vectors/roughtime/two-level-path.bin");

fn verify(response: &[u8], delay_ms: u64) -> Result<RoughtimeObservation, RoughtimeError> {
    RoughtimeProbe::new(*SERVER, [0x73; 32]).unwrap().verify(
        response,
        delay_ms,
        NonZeroU64::new(1000).unwrap(),
        NonZeroU32::new(2).unwrap(),
    )
}

#[test]
fn request_and_signed_observations_match_independent_witnesses() {
    let probe = RoughtimeProbe::new(*SERVER, [0x73; 32]).unwrap();
    assert_eq!(probe.request(), REQUEST);
    for response in [RESPONSE, PATH_RESPONSE] {
        let observed = verify(response, 750).expect("authenticated server observation");
        assert_eq!(observed.processing().earliest_ms(), 1_700_499_998_000);
        assert_eq!(observed.processing().latest_ms(), 1_700_500_002_000);
        assert_eq!(observed.received().earliest_ms(), 1_700_499_998_000);
        assert_eq!(observed.received().latest_ms(), 1_700_500_002_750);
    }
    assert_eq!(
        verify(RESPONSE, 1001),
        Err(RoughtimeError::ObservationBounds)
    );
}

#[test]
fn authenticated_but_invalid_observations_are_rejected() {
    let cases: &[(&[u8], RoughtimeError)] = &[
        (
            include_bytes!("../../../spec/vectors/roughtime/unused-index-bits.bin"),
            RoughtimeError::RequestBinding,
        ),
        (
            include_bytes!("../../../spec/vectors/roughtime/expired-delegation.bin"),
            RoughtimeError::Delegation,
        ),
        (
            include_bytes!("../../../spec/vectors/roughtime/zero-radius.bin"),
            RoughtimeError::ObservationBounds,
        ),
        (
            include_bytes!("../../../spec/vectors/roughtime/unrepresentable-time.bin"),
            RoughtimeError::ObservationBounds,
        ),
    ];
    for (response, expected) in cases {
        assert_eq!(verify(response, 750), Err(*expected));
    }
}

#[test]
fn response_requires_the_exact_probe_and_long_term_key() {
    let max_delay = NonZeroU64::new(1000).unwrap();
    let max_radius = NonZeroU32::new(2).unwrap();
    let other_nonce = RoughtimeProbe::new(*SERVER, [0x74; 32]).unwrap();
    assert_eq!(
        other_nonce.verify(RESPONSE, 750, max_delay, max_radius),
        Err(RoughtimeError::RequestBinding),
    );

    let other = ed25519_dalek::SigningKey::from_bytes(&[0x64; 32]);
    let other_key = RoughtimeProbe::new(other.verifying_key().to_bytes(), [0x73; 32]).unwrap();
    assert_eq!(
        other_key.verify(RESPONSE, 750, max_delay, max_radius),
        Err(RoughtimeError::Delegation),
    );
    assert!(matches!(
        RoughtimeProbe::new([0; 32], [0x73; 32]),
        Err(RoughtimeError::ServerKey)
    ));
}

#[test]
fn frame_budgets_and_canonical_header_are_checked_before_using_fields() {
    for end in 0..RESPONSE.len() {
        assert!(verify(&RESPONSE[..end], 750).is_err());
    }
    let mut extra = RESPONSE.to_vec();
    extra.push(0);
    assert_eq!(verify(&extra, 750), Err(RoughtimeError::Packet));
    assert_eq!(verify(&[0; 1037], 750), Err(RoughtimeError::Packet));

    let mut count = RESPONSE.to_vec();
    count[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(verify(&count, 750), Err(RoughtimeError::Message));

    let mut offset = RESPONSE.to_vec();
    offset[16] |= 1;
    assert_eq!(verify(&offset, 750), Err(RoughtimeError::Message));

    // The first tag's value is the response signature.
    let fields = u32::from_le_bytes(RESPONSE[12..16].try_into().unwrap()) as usize;
    let mut broken_signature = RESPONSE.to_vec();
    broken_signature[12 + 8 * fields] ^= 1;
    assert_eq!(
        verify(&broken_signature, 750),
        Err(RoughtimeError::Signature)
    );
}

#[test]
fn holdover_uses_bounded_elapsed_drift_and_rejects_point_consumers() {
    let elapsed = FixedClock::new(100);
    let source = RoughtimeHoldover::new(
        verify(RESPONSE, 750).unwrap(),
        100,
        Arc::new(Elapsed(elapsed.clone())),
        HoldoverPolicy {
            max_elapsed_ms: NonZeroU64::new(5000).unwrap(),
            max_width_ms: NonZeroU64::new(4755).unwrap(),
            max_drift_ppm: 100,
        },
    )
    .unwrap();
    let source = Arc::new(source);
    let decision = DecisionTime::from_interval_clock(source.clone());
    assert_eq!(
        decision.now_ms(),
        Err(DecisionTimeError::IntervalUnsupported)
    );

    elapsed.set(1100);
    let projected = decision.interval().unwrap();
    assert_eq!(projected.earliest_ms(), 1_700_499_998_998);
    assert_eq!(projected.latest_ms(), 1_700_500_003_752);
    assert_eq!(source.checked_interval_with_margin(500).unwrap(), projected);
    assert_eq!(
        source.checked_interval_with_margin(4000),
        Err(DecisionTimeError::HoldoverUnavailable),
    );
    assert_eq!(decision.interval().unwrap(), projected);
    assert_eq!(
        decision.check_interval_until(projected.latest_ms()),
        Err(DecisionTimeError::Expired {
            now: projected.latest_ms(),
            valid_until: projected.latest_ms(),
        }),
    );
    elapsed.set(5100);
    assert_eq!(
        decision.interval(),
        Err(DecisionTimeError::HoldoverUnavailable)
    );
    // Even a reading later than receipt cannot undo observed holdover expiry.
    elapsed.set(1200);
    assert_eq!(
        decision.interval(),
        Err(DecisionTimeError::HoldoverUnavailable)
    );
}

struct MeasurementFixture {
    elapsed: FixedClock,
    keys: [[u8; 32]; 3],
    policy: MeasurementPolicy,
}

impl MeasurementFixture {
    fn new() -> Self {
        let wire = include_bytes!("../../../spec/vectors/roughtime/chain-keys.bin");
        Self {
            elapsed: FixedClock::new(0),
            keys: core::array::from_fn(|i| wire[i * 32..(i + 1) * 32].try_into().unwrap()),
            policy: MeasurementPolicy {
                max_round_trip_ms: NonZeroU64::new(6).unwrap(),
                max_radius_seconds: NonZeroU32::new(2).unwrap(),
                holdover: HoldoverPolicy {
                    max_elapsed_ms: NonZeroU64::new(100).unwrap(),
                    max_width_ms: NonZeroU64::new(5100).unwrap(),
                    max_drift_ppm: 0,
                },
            },
        }
    }

    fn start(&self) -> Result<RoughtimeMeasurement, RoughtimeError> {
        RoughtimeMeasurement::new(
            self.keys,
            Arc::new(Elapsed(self.elapsed.clone())),
            self.policy,
        )
    }

    fn replay(&self, responses: &[u8]) -> Result<RoughtimeMeasurement, RoughtimeError> {
        let mut measurement = self.start()?;
        let frames = responses.chunks_exact(RESPONSE.len());
        assert!(frames.remainder().is_empty());
        for (i, response) in frames.enumerate() {
            let send_at = i as u64 * 10;
            self.elapsed.set(send_at);
            let pending = measurement.begin([0x73 + i as u8; 32])?;
            assert_eq!(pending.source_index(), i % 3);
            if i == 0 {
                assert_eq!(pending.request(), REQUEST);
            }
            self.elapsed.set(send_at + 5);
            measurement = pending.accept(response)?;
        }
        Ok(measurement)
    }
}

const CHAIN: &[u8] = include_bytes!("../../../spec/vectors/roughtime/chain.bin");

#[test]
fn chained_openssl_measurement_encloses_all_sources_and_ages_from_first_receipt() {
    let fixture = MeasurementFixture::new();
    let source = fixture.replay(CHAIN).unwrap().finish().unwrap();
    let result = source.checked_interval().unwrap();
    assert_eq!(result.earliest_ms(), 1_700_499_998_019);
    assert_eq!(result.latest_ms(), 1_700_500_003_038);
    fixture.elapsed.set(104);
    assert!(source.checked_interval().is_ok());
    fixture.elapsed.set(105);
    assert_eq!(
        source.checked_interval(),
        Err(DecisionTimeError::HoldoverUnavailable),
    );

    let mut fixture = MeasurementFixture::new();
    fixture.policy.holdover.max_width_ms = NonZeroU64::new(5000).unwrap();
    assert!(matches!(
        fixture.replay(CHAIN).unwrap().finish(),
        Err(RoughtimeError::ObservationBounds),
    ));
}

#[test]
fn chained_measurement_rejects_nonadjacent_contradictions() {
    let contradictory = include_bytes!("../../../spec/vectors/roughtime/contradictory-chain.bin");
    assert!(matches!(
        MeasurementFixture::new().replay(contradictory),
        Err(RoughtimeError::CausalOrder),
    ));
}

#[test]
fn chained_measurement_rejects_partial_replayed_and_mistimed_responses() {
    let mut fixture = MeasurementFixture::new();
    fixture.keys[2] = fixture.keys[0];
    assert!(matches!(
        fixture.start(),
        Err(RoughtimeError::DuplicateServer)
    ));

    let fixture = MeasurementFixture::new();
    let first_only = &CHAIN[..RESPONSE.len()];
    assert!(matches!(
        fixture.replay(first_only).unwrap().finish(),
        Err(RoughtimeError::MeasurementState),
    ));
    let replay = [first_only, first_only].concat();
    assert!(matches!(
        fixture.replay(&replay),
        Err(RoughtimeError::RequestBinding),
    ));

    fixture.elapsed.set(10);
    let pending = fixture.start().unwrap().begin([0x73; 32]).unwrap();
    fixture.elapsed.set(9);
    assert!(matches!(
        pending.accept(first_only),
        Err(RoughtimeError::ElapsedTime),
    ));
    let pending = fixture.start().unwrap().begin([0x73; 32]).unwrap();
    fixture.elapsed.set(15);
    assert!(matches!(
        pending.accept(first_only),
        Err(RoughtimeError::ObservationBounds),
    ));
}
