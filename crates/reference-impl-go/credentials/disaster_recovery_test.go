package credentials

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestDisasterRecoveryFloors(t *testing.T) {
	dir := "../../../spec/vectors/disaster-batch"
	wire, err := os.ReadFile(filepath.Join(dir, "round.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	logged, err := decodeLoggedHybrid44(wire, maxLoggedDisasterBatch)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := decodeDisasterBatch(logged.envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	floors := readDisasterRecoveryFloors(t)
	if len(floors) != len(batch.records)+1 {
		t.Fatalf("expected a floor for every prefix, got %d", len(floors))
	}
	rootEd, _, root := fixtureKeys(t, 0x77)
	for i := 1; i < len(floors); i++ {
		floor, err := VerifyDisasterLogPrefix(batch.records[:i], batch.Site, root, batch.Round, floors[i-1])
		if err != nil || floor != floors[i] {
			t.Fatalf("prefix %d: got %x, want %x, error %v", i, floor.Fingerprint, floors[i].Fingerprint, err)
		}
	}
	if _, err := VerifyDisasterLogPrefix(batch.records[:2], batch.Site, root, batch.Round, floors[3]); !errors.Is(err, ErrDisasterLogFloor) {
		t.Fatalf("accepted a backup missing the retained close: %v", err)
	}
	if final, err := VerifyDisasterLogPrefix(batch.records, batch.Site, root, batch.Round, floors[1]); err != nil || final != floors[3] {
		t.Fatalf("could not recover the authenticated suffix: %v", err)
	}

	// The fork has a valid opening signature under the same key and round.
	// Since its original signed bytes differ, it cannot match the retained floor.
	envelope, err := cose.Decode(batch.records[0], cose.Sign1, maxDisasterRecord)
	if err != nil {
		t.Fatal(err)
	}
	fork, err := decodeDisasterLogEntry(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	fork.timestamp--
	signed, err := cose.Sign(cose.Sign1, fork.encode(), "disaster-log-entry", nil, rootEd, nil)
	if err != nil {
		t.Fatal(err)
	}
	forked, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDisasterLogPrefix([][]byte{forked}, batch.Site, root, batch.Round, floors[1]); !errors.Is(err, ErrDisasterLogFloor) {
		t.Fatalf("accepted a different signed prefix of the same length: %v", err)
	}
}

func readDisasterRecoveryFloors(t *testing.T) []DisasterLogFloor {
	t.Helper()
	text, err := os.ReadFile("../../../spec/vectors/disaster-batch/recovery-floors.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(text), []byte{'\n'})
	var floors []DisasterLogFloor
	for i, line := range lines {
		var expected DisasterLogFloor
		var fingerprint string
		if _, err := fmt.Sscanf(string(line), "%d %s", &expected.Count, &fingerprint); err != nil {
			t.Fatal(err)
		}
		decoded, err := hex.DecodeString(fingerprint)
		if err != nil || len(decoded) != 32 || expected.Count != uint64(i) {
			t.Fatalf("invalid fixture floor for prefix %d", i)
		}
		copy(expected.Fingerprint[:], decoded)
		floors = append(floors, expected)
	}
	return floors
}
