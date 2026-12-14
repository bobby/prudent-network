package roughtime

import (
	"crypto/ed25519"
	"math/bits"
)

const driftScale = uint64(1_000_000)

// Exchange supplies the original elapsed-clock readings and the fresh
// entropy for one request. Readings come from one suspend-inclusive clock.
type Exchange struct {
	Entropy    [32]byte
	Response   []byte
	SentMS     uint64
	ReceivedMS uint64
}

type MeasurementLimits struct {
	Probe      ProbeLimits
	MaxAgeMS   uint64
	MaxWidthMS uint64
	DriftPPM   uint32
}

type Measurement struct {
	bounds      Interval
	oldestMS    uint64
	completedMS uint64
	limits      MeasurementLimits
}

// VerifyMeasurement verifies two ordered rounds through three independently
// administered sources. The caller selects the three pinned keys and supplies
// the exchanges in send and receive order.
func VerifyMeasurement(pins [3][ed25519.PublicKeySize]byte, exchanges [6]Exchange, limits MeasurementLimits) (Measurement, error) {
	if pins[0] == pins[1] || pins[0] == pins[2] || pins[1] == pins[2] {
		return Measurement{}, ErrServerSet
	}
	if limits.MaxAgeMS == 0 || limits.MaxWidthMS == 0 || uint64(limits.DriftPPM) >= driftScale {
		return Measurement{}, ErrBounds
	}
	var observed [6]Observation
	var previous []byte
	var receivedAt uint64
	for i, exchange := range exchanges {
		if exchange.SentMS < receivedAt || exchange.ReceivedMS < exchange.SentMS {
			return Measurement{}, ErrElapsed
		}
		nonce := exchange.Entropy
		if i > 0 {
			nonce = hash32(previous, nonce[:])
		}
		probe, err := NewProbe(pins[i%len(pins)], nonce)
		if err != nil {
			return Measurement{}, err
		}
		_, roundTripMS, ok := elapsedBounds(exchange.ReceivedMS-exchange.SentMS, limits.DriftPPM)
		if !ok {
			return Measurement{}, ErrElapsed
		}
		observation, err := probe.Verify(exchange.Response, roundTripMS, limits.Probe)
		if err != nil {
			return Measurement{}, err
		}
		for _, earlier := range observed[:i] {
			if earlier.Processing.EarliestMS > observation.Processing.LatestMS {
				return Measurement{}, ErrCausalOrder
			}
		}
		observed[i] = observation
		previous = exchange.Response
		receivedAt = exchange.ReceivedMS
	}

	// The enclosing interval preserves evidence from any honest source.
	// Project all earlier receipts to the instant of the last receipt.
	bounds := observed[len(observed)-1].Received
	for i, earlier := range observed[:len(observed)-1] {
		projected, ok := project(earlier.Received, receivedAt-exchanges[i].ReceivedMS, limits.DriftPPM)
		if !ok {
			return Measurement{}, ErrElapsed
		}
		bounds.EarliestMS = min(bounds.EarliestMS, projected.EarliestMS)
		bounds.LatestMS = max(bounds.LatestMS, projected.LatestMS)
	}
	measurement := Measurement{bounds, exchanges[0].ReceivedMS, receivedAt, limits}
	if _, err := measurement.IntervalAt(receivedAt); err != nil {
		return Measurement{}, err
	}
	return measurement, nil
}

// IntervalAt evaluates the original observation budget at a supplied elapsed
// reading. A live caller must separately retain its monotonic reading floor.
func (m Measurement) IntervalAt(nowMS uint64) (Interval, error) {
	if nowMS < m.completedMS {
		return Interval{}, ErrElapsed
	}
	_, age, ok := elapsedBounds(nowMS-m.oldestMS, m.limits.DriftPPM)
	if !ok || age > m.limits.MaxAgeMS {
		return Interval{}, ErrBounds
	}
	bounds, ok := project(m.bounds, nowMS-m.completedMS, m.limits.DriftPPM)
	if !ok || bounds.LatestMS-bounds.EarliestMS > m.limits.MaxWidthMS {
		return Interval{}, ErrBounds
	}
	return bounds, nil
}

func project(bounds Interval, elapsedMS uint64, driftPPM uint32) (Interval, bool) {
	lower, upper, ok := elapsedBounds(elapsedMS, driftPPM)
	if !ok {
		return Interval{}, false
	}
	earliest, lowCarry := bits.Add64(bounds.EarliestMS, lower, 0)
	latest, highCarry := bits.Add64(bounds.LatestMS, upper, 0)
	return Interval{earliest, latest}, lowCarry == 0 && highCarry == 0
}

func elapsedBounds(measuredMS uint64, driftPPM uint32) (uint64, uint64, bool) {
	drift := uint64(driftPPM)
	if drift >= driftScale {
		return 0, 0, false
	}
	// Whole-millisecond readings can lose one millisecond between the
	// two sampling instants. Bound the frequency error in both directions.
	var earliest uint64
	if measuredMS > 0 {
		hi, lo := bits.Mul64(measuredMS-1, driftScale)
		earliest, _ = bits.Div64(hi, lo, driftScale+drift)
	}
	hi, lo := bits.Mul64(measuredMS, driftScale)
	lo, carry := bits.Add64(lo, driftScale, 0)
	hi += carry
	if hi >= driftScale-drift {
		return 0, 0, false
	}
	latest, remainder := bits.Div64(hi, lo, driftScale-drift)
	if remainder != 0 {
		latest, carry = bits.Add64(latest, 1, 0)
		if carry != 0 {
			return 0, 0, false
		}
	}
	return earliest, latest, true
}
