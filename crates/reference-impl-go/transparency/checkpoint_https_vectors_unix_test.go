//go:build linux || darwin

package transparency

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"golang.org/x/mod/sumdb/tlog"
)

const httpsCheckpointFingerprint = "../../../spec/vectors/checkpoint/https-history-fingerprint.sha256"

var regenerateHTTPSCheckpoint = flag.Bool("regenerate-https-checkpoint", false, "write the HTTPS checkpoint history witness")

func TestHTTPSCheckpointRecoveryCorpus(t *testing.T) {
	const origin = "checkpoint.test/log"
	const initialTime = 1000
	const advancedTime = 2000
	const latestSize = 513
	signer, key := checkpointSigner(t, origin)
	pin, err := NewCheckpointPin(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	hashes := checkpointHTTPSOracle(t, latestSize)
	root := func(size uint64) [32]byte {
		t.Helper()
		value, err := tlog.TreeHash(int64(size), hashes)
		if err != nil {
			t.Fatal(err)
		}
		return [32]byte(value)
	}
	tile := func(level int, index int64, width int) []byte {
		t.Helper()
		wire, err := tlog.ReadTileData(tlog.Tile{H: 8, L: level, N: index, W: width}, hashes)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	firstRoot, currentRoot := root(1), root(latestSize)
	seed := CheckpointFloor{origin, pin.LogID(), firstRoot, 1, initialTime}
	candidate := signedCheckpoint(t, signer, origin, latestSize, currentRoot)
	full, higher, tail := tile(0, 0, 256), tile(1, 0, 2), tile(0, 2, 1)
	wholeTail := make([]byte, 256*32)
	copy(wholeTail, tail)
	corrupt := append([]byte(nil), higher...)
	corrupt[32] ^= 1
	var stage atomic.Int32
	var fallback atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" {
			t.Errorf("unexpected checkpoint request: %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/log/checkpoint":
			w.Write(candidate)
		case "/log/tile/0/000":
			w.Write(full)
		case "/log/tile/1/000.p/2":
			if stage.Load() == 0 {
				w.Write(corrupt)
			} else {
				w.Write(higher)
			}
		case "/log/tile/0/002.p/1":
			if stage.Load() == 1 {
				http.NotFound(w, r)
			} else {
				w.Write(tail)
			}
		case "/log/tile/0/002":
			fallback.Add(1)
			w.Write(wholeTail)
		default:
			t.Errorf("unexpected checkpoint resource %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	source, err := NewCheckpointTileSource(server.URL+"/log/", pin, roots)
	if err != nil {
		t.Fatal(err)
	}
	directory := privateCheckpointTestDir(t)
	if err := InitializeCheckpointStore(directory, pin, signedCheckpoint(t, signer, origin, 1, firstRoot), seed); err != nil {
		t.Fatal(err)
	}
	store, err := OpenCheckpointStore(directory, pin, seed)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	clock := func() (uint64, error) { return advancedTime, nil }
	uncertain := func() (roughtime.Interval, error) {
		return roughtime.Interval{EarliestMS: advancedTime * 1_000, LatestMS: advancedTime * 1_000}, nil
	}
	if _, _, err := store.RefreshForReceipt(t.Context(), source, seed, [32]byte{}, seed.reference(), uncertain); !errors.Is(err, ErrCheckpointReceipt) {
		t.Fatalf("wrong log pin returned %v", err)
	}
	before, err := store.DurableFingerprint(seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Refresh(t.Context(), source, seed, clock); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("corrupt consistency tile returned %v", err)
	}
	if after, err := store.DurableFingerprint(seed); err != nil || after != before {
		t.Fatalf("failed refresh changed history: %x, %v", after, err)
	}
	stage.Store(1)
	trusted, err := store.Refresh(t.Context(), source, seed, clock)
	floor := trusted.Floor()
	if err != nil || floor.TreeSize != latestSize || floor.RootHash != currentRoot ||
		floor.ObservedAtSeconds != advancedTime || fallback.Load() != 1 {
		t.Fatalf("partial-tile fallback did not advance the expected floor: %+v, %v", floor, err)
	}

	stage.Store(2)
	checkpoint2 := CheckpointReference{TreeSize: 2, RootHash: root(2)}
	at := func(early, late uint64) func() (roughtime.Interval, error) {
		return func() (roughtime.Interval, error) { return roughtime.Interval{EarliestMS: early, LatestMS: late}, nil }
	}
	head, scoped, err := store.RefreshForReceipt(t.Context(), source, floor, pin.LogID(), checkpoint2, at(3_000_000, 3_003_000))
	if err != nil || head.Floor() != floor || scoped.Reference() != checkpoint2 ||
		scoped.ExpiresAtMS() != (advancedTime+checkpointLifetimeSeconds)*1000 {
		t.Fatalf("historical receipt failed or changed the observation: %+v, %+v, %v", head.Floor(), scoped.Reference(), err)
	}
	if _, err := store.Receipt(floor, checkpoint2); !errors.Is(err, ErrCheckpointReceipt) {
		t.Fatalf("receipt-specific proof changed retained ancestry: %v", err)
	}
	// A successful refresh still returns its verified head when the requested
	// receipt cannot be established.
	fork := checkpoint2
	fork.RootHash[0] ^= 1
	for _, tc := range []struct {
		reference CheckpointReference
		clock     func() (roughtime.Interval, error)
	}{
		{fork, at(3_000_000, 3_000_000)},
		{floor.reference(), at(scoped.ExpiresAtMS()-1, scoped.ExpiresAtMS())},
	} {
		current, scoped, err := store.RefreshForReceipt(t.Context(), source, floor, pin.LogID(), tc.reference, tc.clock)
		if !errors.Is(err, ErrCheckpointReceipt) || current.Floor() != floor || scoped.ValidAt(3_000_000) {
			t.Fatalf("rejected receipt lost the current floor or conveyed authority: %v", err)
		}
	}
	digest, err := store.DurableFingerprint(floor)
	if err != nil {
		t.Fatal(err)
	}
	witness := hex.EncodeToString(digest[:])
	if *regenerateHTTPSCheckpoint {
		if err := os.WriteFile(httpsCheckpointFingerprint, []byte(witness+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	wire, err := os.ReadFile(httpsCheckpointFingerprint)
	if err != nil || strings.TrimSpace(string(wire)) != witness {
		t.Fatalf("HTTPS history fingerprint = %s, want %s, read error %v", witness, wire, err)
	}

	backup, err := os.ReadFile(filepath.Join(directory, checkpointStateName))
	if err != nil {
		t.Fatal(err)
	}
	restored := privateCheckpointTestDir(t)
	if err := os.WriteFile(filepath.Join(restored, checkpointLockName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(restored, checkpointStateName), backup, 0600); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenCheckpointStore(restored, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := restarted.VerifyRecovery(floor, digest); err != nil {
		t.Fatal(err)
	}
	headOnly := privateCheckpointTestDir(t)
	if err := InitializeCheckpointStore(headOnly, pin, candidate, floor); err != nil {
		t.Fatal(err)
	}
	incomplete, err := OpenCheckpointStore(headOnly, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer incomplete.Close()
	if err := incomplete.VerifyRecovery(floor, digest); !errors.Is(err, ErrCheckpointFingerprint) {
		t.Fatalf("recovered head without ancestry returned %v", err)
	}
}

func checkpointHTTPSOracle(t *testing.T, count int) tlog.HashReader {
	t.Helper()
	var stored []tlog.Hash
	reader := tlog.HashReaderFunc(func(indices []int64) ([]tlog.Hash, error) {
		hashes := make([]tlog.Hash, 0, len(indices))
		for _, index := range indices {
			hashes = append(hashes, stored[index])
		}
		return hashes, nil
	})
	for i := range count {
		leaf := binary.BigEndian.AppendUint32(nil, uint32(i))
		hashes, err := tlog.StoredHashes(int64(i), leaf, reader)
		if err != nil {
			t.Fatal(err)
		}
		stored = append(stored, hashes...)
	}
	return reader
}
