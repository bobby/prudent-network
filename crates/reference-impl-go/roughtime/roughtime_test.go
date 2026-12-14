package roughtime

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "vectors", "roughtime", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func entropy(index int) [32]byte {
	return [32]byte(bytes.Repeat([]byte{byte(0x73 + index)}, 32))
}

func TestOpenSSLRequestAndReceivedBounds(t *testing.T) {
	pin := [32]byte(fixture(t, "server-key"))
	probe, err := NewProbe(pin, entropy(0))
	if err != nil {
		t.Fatal(err)
	}
	request := probe.Request()
	if !bytes.Equal(request[:], fixture(t, "request")) {
		t.Fatal("independent encoding changed the locked RFC request")
	}
	want := Observation{
		Processing: Interval{1_700_499_998_000, 1_700_500_002_000},
		Received:   Interval{1_700_499_998_000, 1_700_500_002_750},
	}
	for _, witness := range []string{"single-leaf", "two-level-path"} {
		got, err := probe.Verify(fixture(t, witness), 750, ProbeLimits{1000, 2})
		if err != nil || got != want {
			t.Fatalf("%s: got %+v, %v; want %+v", witness, got, err, want)
		}
	}
}

func TestOpenSSLSignedNegatives(t *testing.T) {
	probe, err := NewProbe([32]byte(fixture(t, "server-key")), entropy(0))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		want error
	}{
		{"unused-index-bits", ErrBinding},
		{"expired-delegation", ErrDelegation},
		{"zero-radius", ErrBounds},
		{"unrepresentable-time", ErrBounds},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := probe.Verify(fixture(t, test.name), 750, ProbeLimits{1000, 2})
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestResponseRequiresExactFramingAndChallenge(t *testing.T) {
	pin := [32]byte(fixture(t, "server-key"))
	response := fixture(t, "single-leaf")
	probe, err := NewProbe(pin, entropy(0))
	if err != nil {
		t.Fatal(err)
	}
	limits := ProbeLimits{1000, 2}
	for i := range response {
		if _, err := probe.Verify(response[:i], 0, limits); err == nil {
			t.Fatalf("accepted truncation at %d", i)
		}
	}
	if _, err := probe.Verify(make([]byte, requestBytes+1), 0, limits); !errors.Is(err, ErrFrame) {
		t.Fatalf("accepted oversized response: %v", err)
	}

	other, err := NewProbe(pin, entropy(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Verify(response, 0, limits); !errors.Is(err, ErrBinding) {
		t.Fatalf("accepted a response to a different challenge: %v", err)
	}
	if _, err := probe.Verify(response, 1001, limits); !errors.Is(err, ErrBounds) {
		t.Fatalf("accepted response outside the delay cap: %v", err)
	}
	if _, err := NewProbe([32]byte{1}, entropy(0)); !errors.Is(err, ErrKey) {
		t.Fatalf("accepted the Ed25519 identity as a server key: %v", err)
	}

	broken := bytes.Clone(response)
	broken[headerBytes+4] |= 1
	if _, err := probe.Verify(broken, 0, limits); !errors.Is(err, ErrMessage) {
		t.Fatalf("accepted misaligned offset: %v", err)
	}
	broken = bytes.Clone(response)
	body := broken[headerBytes:]
	count := binary.LittleEndian.Uint32(body)
	broken[headerBytes+8*count] ^= 1 // The first value is the response signature.
	if _, err := probe.Verify(broken, 0, limits); !errors.Is(err, ErrResponse) {
		t.Fatalf("accepted corrupt signed response: %v", err)
	}
}

func exchangesFrom(t *testing.T, name string) ([3][32]byte, [6]Exchange) {
	t.Helper()
	keyBytes := fixture(t, "chain-keys")
	if len(keyBytes) != 96 {
		t.Fatalf("invalid chain key fixture length %d", len(keyBytes))
	}
	var keys [3][32]byte
	for i := range keys {
		keys[i] = [32]byte(keyBytes[i*32:])
	}
	responseBytes := len(fixture(t, "single-leaf"))
	wire := fixture(t, name)
	var exchanges [6]Exchange
	for i := range exchanges {
		start := i * responseBytes
		if start+responseBytes <= len(wire) {
			exchanges[i] = Exchange{
				Entropy:    entropy(i),
				Response:   wire[start : start+responseBytes],
				SentMS:     uint64(i) * 10,
				ReceivedMS: uint64(i)*10 + 5,
			}
		}
	}
	return keys, exchanges
}

func TestOpenSSLChainAndHoldoverBounds(t *testing.T) {
	keys, exchanges := exchangesFrom(t, "chain")
	limits := MeasurementLimits{Probe: ProbeLimits{6, 2}, MaxAgeMS: 100, MaxWidthMS: 5100}
	measurement, err := VerifyMeasurement(keys, exchanges, limits)
	if err != nil {
		t.Fatal(err)
	}
	want := Interval{1_700_499_998_019, 1_700_500_003_038}
	if got, err := measurement.IntervalAt(55); err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	if _, err := measurement.IntervalAt(104); err != nil {
		t.Fatal(err)
	}
	if _, err := measurement.IntervalAt(105); !errors.Is(err, ErrBounds) {
		t.Fatalf("holdover survived its original age limit: %v", err)
	}

	limits.MaxWidthMS = 5000
	if _, err := VerifyMeasurement(keys, exchanges, limits); !errors.Is(err, ErrBounds) {
		t.Fatalf("accepted excessively wide authority: %v", err)
	}
}

func TestChainRejectsNonadjacentContradictionsAndUnusableInputs(t *testing.T) {
	keys, contradictory := exchangesFrom(t, "contradictory-chain")
	limits := MeasurementLimits{Probe: ProbeLimits{6, 2}, MaxAgeMS: 100, MaxWidthMS: 5100}
	if _, err := VerifyMeasurement(keys, contradictory, limits); !errors.Is(err, ErrCausalOrder) {
		t.Fatalf("missed first-to-third contradiction: %v", err)
	}

	_, valid := exchangesFrom(t, "chain")
	replay := valid
	replay[1].Response = replay[0].Response
	if _, err := VerifyMeasurement(keys, replay, limits); !errors.Is(err, ErrBinding) {
		t.Fatalf("accepted replay in a later probe: %v", err)
	}
	short := valid
	short[5].Response = nil
	if _, err := VerifyMeasurement(keys, short, limits); !errors.Is(err, ErrFrame) {
		t.Fatalf("accepted incomplete measurement: %v", err)
	}
	regressed := valid
	regressed[1].SentMS = regressed[0].ReceivedMS - 1
	if _, err := VerifyMeasurement(keys, regressed, limits); !errors.Is(err, ErrElapsed) {
		t.Fatalf("accepted elapsed time regression: %v", err)
	}
	keys[2] = keys[0]
	if _, err := VerifyMeasurement(keys, valid, limits); !errors.Is(err, ErrServerSet) {
		t.Fatalf("accepted a duplicate key pin: %v", err)
	}
}

func TestElapsedFrequencyErrorIsRoundedOutwards(t *testing.T) {
	earliest, latest, ok := elapsedBounds(1000, 100)
	if !ok || earliest != 998 || latest != 1002 {
		t.Fatalf("unexpected elapsed interval: [%d, %d], %t", earliest, latest, ok)
	}
	if _, _, ok := elapsedBounds(math.MaxUint64, 0); ok {
		t.Fatal("accepted an unrepresentable upper elapsed bound")
	}
}
