//go:build linux

package roughtime

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestOperatorTimeRejectsMalformedAnchorAndOtherNamespace(t *testing.T) {
	anchor := []byte(`{"time_namespace":123,"earliest_ms":10000,"latest_ms":10002,"received_at_ms":100,"oldest_at_ms":90,"max_elapsed_ms":3000,"max_width_ms":100,"max_drift_ppm":100}`)
	elapsed := func() (uint64, error) { return 120, nil }
	if _, err := holdoverFromOperatorObservation(anchor, 124, elapsed); !errors.Is(err, ErrTimeNamespace) {
		t.Fatalf("another namespace returned %v", err)
	}
	for _, changed := range [][]byte{
		bytes.Replace(anchor, []byte(`"oldest_at_ms":90`), []byte(`"oldest_at_ms":101`), 1),
		bytes.Replace(anchor, []byte(`"oldest_at_ms":90,`), nil, 1),
		bytes.Replace(anchor, []byte(`"oldest_at_ms":90`), []byte(`"oldest_at_ms":90,"oldest_at_ms":91`), 1),
		bytes.Replace(anchor, []byte(`"oldest_at_ms":90`), []byte(`"oldest_at_ms":90,"unknown":1`), 1),
		bytes.Replace(anchor, []byte(`"latest_ms":10002`), []byte(`"latest_ms":9000`), 1),
	} {
		if _, err := holdoverFromOperatorObservation(changed, 123, elapsed); !errors.Is(err, ErrOperatorObservation) {
			t.Fatalf("invalid anchor returned %v", err)
		}
	}
}

// The Rust stock service runs this executable against its configured socket.
func TestStockOperatorTimePublication(t *testing.T) {
	socket := os.Getenv("PRUDENT_TEST_OPERATOR_TIME_SOCKET")
	if socket == "" {
		t.Skip("requires the stock Rust time publisher")
	}
	ctx := t.Context()
	if os.Getenv("PRUDENT_TEST_OPERATOR_TIME_UNAVAILABLE") == "1" {
		if _, err := LoadOperatorTime(ctx, socket); !errors.Is(err, ErrOperatorUnavailable) {
			t.Fatalf("unavailable publication returned %v", err)
		}
		return
	}
	real, err := LoadOperatorTime(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	bounds, err := real.IntervalWithMargin(25)
	if err != nil || bounds.EarliestMS >= bounds.LatestMS {
		t.Fatalf("live interval: %+v, %v", bounds, err)
	}
	operatorSuspendWitness(t, socket)
}

func operatorSuspendWitness(t *testing.T, socket string) {
	t.Helper()
	offset := uint64(0)
	hold, err := loadOperatorTime(t.Context(), socket, func() (uint64, error) {
		boot, err := bootElapsedMS()
		return boot + offset, err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Only the suspend-inclusive clock jumps. No new publisher observation
	// is imported, and a later regression cannot revive this holdover.
	offset = hold.measurement.limits.MaxAgeMS + 1
	if _, err := hold.IntervalWithMargin(0); !errors.Is(err, ErrBounds) {
		t.Fatalf("elapsed suspend budget returned %v", err)
	}
	offset = 0
	if _, err := hold.IntervalWithMargin(0); !errors.Is(err, ErrElapsed) {
		t.Fatalf("regressed boot clock returned %v", err)
	}
}
