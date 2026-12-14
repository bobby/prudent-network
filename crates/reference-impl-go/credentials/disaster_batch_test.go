package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func TestIndependentDisasterBatch(t *testing.T) {
	const (
		site = "did:web:site.example"
		now  = uint64(1_700_500_000_000)
	)
	rootEd, rootML, rootKeys := fixtureKeys(t, 0x77)
	read := func(corpus, name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join("../../../spec/vectors", corpus, name))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	sign := func(scheme cose.Scheme, payload []byte, purpose string) []byte {
		t.Helper()
		key := rootML
		if scheme == cose.Sign1 {
			key = nil
		}
		env, err := cose.Sign(scheme, payload, purpose, nil, rootEd, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	roundID := [8]byte(bytes.Repeat([]byte{0xAA}, 8))
	batch := DisasterBatch{Site: site, Round: roundID, Opened: now - 100, Closed: now + 100}
	entries := []disasterLogEntry{
		{round: roundID, timestamp: batch.Opened, kind: "round_open", proof: bytes.Repeat([]byte{0xCC}, 64)},
		{round: roundID, timestamp: now, kind: "issuance", payload: read("disaster-authorization", "authorization.cbor")},
		{round: roundID, timestamp: batch.Closed, kind: "round_close"},
	}
	head := disasterGenesis
	for i, e := range entries {
		e.seq, e.previous = uint64(i), head
		payload := e.encode()
		head = sha256.Sum256(payload)
		batch.records = append(batch.records, sign(cose.Sign1, payload, "disaster-log-entry"))
	}
	batch.Head = head
	positiveEnvelope := sign(cose.Hybrid44, batch.encode(), disasterBatchPurpose)

	const origin = "conformance.example/disaster-log"
	seed := bytes.Repeat([]byte{0x71}, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	vkey, err := note.NewEd25519VerifierKey("conformance.example/disaster-log-key", pub)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(origin, vkey)
	if err != nil {
		t.Fatal(err)
	}
	policy := CredentialLogPin{ID: pin.LogID(), Origin: origin}
	context, err := cose.ExternalAAD(disasterBatchPurpose, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"round", "wrong-head", "duplicate-issuance", "broken-link", "missing-countersignature", "competing-round"}
	var hashes []tlog.Hash
	reader := tlog.HashReaderFunc(func(indices []int64) ([]tlog.Hash, error) {
		values := make([]tlog.Hash, len(indices))
		for i, index := range indices {
			values[i] = hashes[index]
		}
		return values, nil
	})
	generated := make([]loggedEnvelope, len(names))
	for i, name := range names {
		wire := read("disaster-batch", name+".cbor")
		item, err := decodeLoggedHybrid44(wire, maxLoggedDisasterBatch)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			item.wire = positiveEnvelope
		}
		item.log, item.index, item.size = policy.ID, uint64(i), uint64(len(names))
		item.opening = repeatedBytes32(0x31)
		digest, err := transparency.Digest(context, rootKeys.Thumbprint(), item.log, item.opening, item.wire)
		if err != nil {
			t.Fatal(err)
		}
		item.anchor, err = transparency.Sign(digest, repeatedBytes32(0x41+byte(i)))
		if err != nil {
			t.Fatal(err)
		}
		entry, err := item.anchor.Entry(digest)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := tlog.StoredHashes(int64(i), entry, reader)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, stored...)
		generated[i] = item
	}
	root, err := tlog.TreeHash(int64(len(names)), reader)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := pin.Restore(read("disaster-batch", "checkpoint.note"), transparency.CheckpointFloor{
		Origin: origin, LogID: policy.ID, TreeSize: uint64(len(names)), RootHash: [32]byte(root), ObservedAtSeconds: now / 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		item := generated[i]
		proof, err := tlog.ProveRecord(int64(len(names)), int64(i), reader)
		if err != nil {
			t.Fatal(err)
		}
		item.path = nil
		for _, sibling := range proof {
			item.path = append(item.path, [32]byte(sibling))
		}
		item.root = [32]byte(root)
		wire := read("disaster-batch", name+".cbor")
		if !bytes.Equal(loggedFixtureBytes(item), wire) {
			t.Fatalf("Go did not reproduce %s", name)
		}
		ref, err := DisasterBatchReceiptReference(wire)
		if err != nil || ref != checkpoint.Receipt().Reference() {
			t.Fatalf("checkpoint reference for %s: %v", name, err)
		}
		verified, err := VerifyLoggedDisasterBatch(wire, site, rootKeys, policy, checkpoint.Receipt(), now)
		switch name {
		case "competing-round":
			if err != nil || verified.Round != roundID {
				t.Fatalf("competing batch should authenticate as a standalone receipt: %v", err)
			}
		case "round":
			wantID := [16]byte(bytes.Repeat([]byte{0x55}, 16))
			if err != nil || verified.Round != roundID || len(verified.IssuanceIDs) != 1 || verified.IssuanceIDs[0] != wantID {
				t.Fatalf("valid batch: %v", err)
			}
		default:
			if !errors.Is(err, ErrDisasterBatch) {
				t.Fatalf("%s: got %v, want %v", name, err, ErrDisasterBatch)
			}
		}
	}
	floors := readDisasterRecoveryFloors(t)
	reconcile := func(name string, round [8]byte, floor DisasterLogFloor, earliest, latest uint64) (DisasterLogFloor, error) {
		t.Helper()
		_, current, err := ReconcileLoggedDisasterBatch(
			read("disaster-batch", name+".cbor"), site, rootKeys,
			RetainedDisasterRound{Round: round, Floor: floor},
			policy, checkpoint.Receipt(),
			roughtime.Interval{EarliestMS: earliest, LatestMS: latest},
		)
		return current, err
	}
	for _, floor := range []DisasterLogFloor{floors[1], floors[3]} {
		if final, err := reconcile("round", roundID, floor, now+100, now+200); err != nil || final != floors[3] {
			t.Fatalf("authentic continuation or replay: floor %d, err %v", final.Count, err)
		}
	}
	for _, c := range []struct {
		name   string
		round  [8]byte
		floor  DisasterLogFloor
		bounds [2]uint64
		want   error
	}{
		{"competing-round", roundID, floors[1], [2]uint64{now + 100, now + 200}, ErrDisasterLogFloor},
		{"round", [8]byte{0xBB}, floors[1], [2]uint64{now + 100, now + 200}, ErrDisasterLogFloor},
		{"round", roundID, floors[0], [2]uint64{now + 100, now + 200}, ErrDisasterLogFloor},
		{"round", roundID, floors[1], [2]uint64{now + 99, now + 200}, ErrDisasterBatch},
		{"round", roundID, floors[1], [2]uint64{now + 100, now + 86_400_000}, ErrTime},
	} {
		if _, err := reconcile(c.name, c.round, c.floor, c.bounds[0], c.bounds[1]); !errors.Is(err, c.want) {
			t.Fatalf("%s reconciliation with bounds %v: got %v, want %v", c.name, c.bounds, err, c.want)
		}
	}
	authorization := read("disaster-authorization", "authorization.cbor")
	roster := read("disaster-authorization", "roster.cbor")
	current := RetainedDisasterRound{Round: roundID, Floor: floors[2]}
	peer := func(records [][]byte, floor DisasterLogFloor, time roughtime.Interval) (RecoveredDisasterPeer, error) {
		return VerifyRecoveredDisasterPeer(authorization, roster, records,
			RetainedDisasterRound{Round: roundID, Floor: floor}, site, rootKeys, time)
	}
	if _, err := peer(batch.records[:1], floors[1], roughtime.Interval{EarliestMS: now, LatestMS: now}); !errors.Is(err, ErrDisasterIssuance) {
		t.Fatalf("opening alone returned %v", err)
	}
	allowed, err := peer(batch.records[:2], floors[2], roughtime.Interval{EarliestMS: now, LatestMS: now})
	_, _, device := fixtureKeys(t, 0xff)
	if err != nil || allowed != (RecoveredDisasterPeer{Site: site, Thumbprint: device.Thumbprint()}) {
		t.Fatalf("restored open round did not authorize the expected local peer: %v", err)
	}
	if _, err := peer(batch.records[:2], floors[2], roughtime.Interval{EarliestMS: now, LatestMS: now + 501}); !errors.Is(err, ErrDisasterQuorum) {
		t.Fatalf("outage without a valid quorum through the interval returned %v", err)
	}
	closedWire := read("disaster-batch", "round.cbor")
	_, approved, err := ReconcileLoggedDisasterBatch(
		closedWire, site, rootKeys, current, policy, checkpoint.Receipt(),
		roughtime.Interval{EarliestMS: now + 100, LatestMS: now + 101},
	)
	if err != nil || approved != floors[3] {
		t.Fatalf("reconciling the exact issued prefix returned %+v, %v", approved, err)
	}
	healedAt := roughtime.Interval{EarliestMS: now + 101, LatestMS: now + 101}
	if _, err := peer(batch.records[:2], approved, healedAt); !errors.Is(err, ErrDisasterLogFloor) {
		t.Fatalf("approved closed floor allowed restoration of the open prefix: %v", err)
	}
	if _, err := peer(batch.records, approved, healedAt); !errors.Is(err, ErrDisasterClosed) {
		t.Fatalf("a reconciled close allowed new emergency admission: %v", err)
	}
	ordinary, err := NewMembershipVerifier(map[string]KeySet{site: rootKeys}, policy)
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := (Presentation{Member: closedWire}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := ordinary.Verify(presentation, nil, NewMembershipSources(
		func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
			return checkpoint.Receipt(), nil
		},
		func(string, StatusReference, uint64) (StatusObservation, error) {
			t.Error("audit evidence reached ordinary membership status")
			return StatusObservation{}, ErrStatusReference
		},
	), healedAt.EarliestMS); err == nil || len(result.Scopes) != 0 {
		t.Fatalf("audit evidence conveyed ordinary membership: %+v, %v", result.Scopes, err)
	}
	if _, err := VerifyLoggedDisasterBatch(
		read("disaster-batch", "invalid-receipt.cbor"), site, rootKeys, policy, checkpoint.Receipt(), now,
	); !errors.Is(err, ErrCredentialReceipt) {
		t.Fatalf("changed inclusion proof: %v", err)
	}
	if _, err := VerifyLoggedDisasterBatch(
		read("disaster-batch", "round.cbor"), site, rootKeys, policy, checkpoint.Receipt(), now+86_400_000,
	); !errors.Is(err, ErrTime) {
		t.Fatalf("expired checkpoint: %v", err)
	}
}
