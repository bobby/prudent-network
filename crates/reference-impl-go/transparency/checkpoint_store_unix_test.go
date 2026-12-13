//go:build linux || darwin

package transparency

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const storeFixtureOrigin = "store.example/log"

func privateCheckpointTestDir(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "store")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func storeFixture(t *testing.T) (CheckpointPin, note.Signer, []byte, CheckpointFloor) {
	t.Helper()
	signer, key := checkpointSigner(t, "store.example/log-key")
	pin, err := NewCheckpointPin(storeFixtureOrigin, key)
	if err != nil {
		t.Fatal(err)
	}
	root := Leaf([]byte("committed first entry"))
	old := signedCheckpoint(t, signer, storeFixtureOrigin, 1, root)
	return pin, signer, old, CheckpointFloor{storeFixtureOrigin, pin.LogID(), root, 1, 2000}
}

func TestCheckpointStoreRestartsAndRejectsARestoredOlderFile(t *testing.T) {
	pin, signer, oldNote, oldFloor := storeFixture(t)
	directory := privateCheckpointTestDir(t)
	if _, err := OpenCheckpointStore(directory, pin, oldFloor); err == nil {
		t.Fatal("opening absent state initialized a checkpoint store")
	}
	if err := InitializeCheckpointStore(directory, pin, oldNote, oldFloor); err != nil {
		t.Fatal(err)
	}
	if err := InitializeCheckpointStore(directory, pin, oldNote, oldFloor); !errors.Is(err, os.ErrExist) {
		t.Fatalf("initializing existing state: %v", err)
	}
	checkpointPath := filepath.Join(directory, checkpointStateName)
	oldState, err := os.ReadFile(checkpointPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenCheckpointStore(directory, pin, oldFloor)
	if err != nil {
		t.Fatal(err)
	}
	leaf := Leaf([]byte("new entry"))
	nextRoot := [32]byte(tlog.NodeHash(tlog.Hash(oldFloor.RootHash), tlog.Hash(leaf)))
	nextNote := signedCheckpoint(t, signer, storeFixtureOrigin, 2, nextRoot)
	if _, err := store.Advance(oldFloor, nextNote, nil, 2001); err == nil {
		t.Fatal("advance succeeded without a consistency proof")
	}
	if head, err := store.Current(oldFloor); err != nil || head.Floor() != oldFloor {
		t.Fatalf("failed advance disturbed the previous floor: %v", err)
	}
	next, err := store.Advance(oldFloor, nextNote, [][32]byte{leaf}, 2001)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointStore(directory, pin, oldFloor); !errors.Is(err, ErrCheckpointContinuity) {
		t.Fatalf("stale independent floor unexpectedly opened the new state: %v", err)
	}
	floor := next.Floor()
	restarted, err := OpenCheckpointStore(directory, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	receipt, err := restarted.Receipt(floor, oldFloor.reference())
	atOldExpiry := (oldFloor.ObservedAtSeconds + checkpointLifetimeSeconds) * 1000
	if err != nil || receipt.Reference() != oldFloor.reference() ||
		!receipt.ValidAt(atOldExpiry) || receipt.ValidAt(atOldExpiry+1000) {
		t.Fatalf("retained receipt did not inherit the current head's freshness: %v", err)
	}
	fork := oldFloor.reference()
	fork.RootHash[0] ^= 1
	if _, err := restarted.Receipt(floor, fork); !errors.Is(err, ErrCheckpointReceipt) {
		t.Fatalf("a different root was accepted at the retained size: %v", err)
	}
	before, err := os.ReadFile(checkpointPath)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := restarted.Advance(floor, nextNote, nil, floor.ObservedAtSeconds+checkpointLifetimeSeconds)
	if err != nil || duplicate.Floor() != floor || duplicate.ValidAt((floor.ObservedAtSeconds+checkpointLifetimeSeconds)*1000) {
		t.Fatalf("replaying the note refreshed the checkpoint after restart: %v", err)
	}
	after, err := os.ReadFile(checkpointPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("duplicate checkpoint rewrote the retained state: %v", err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(checkpointPath, oldState, 0o600); err != nil {
		t.Fatal(err)
	}
	if restored, err := OpenCheckpointStore(directory, pin, floor); !errors.Is(err, ErrCheckpointContinuity) {
		if restored != nil {
			restored.Close()
		}
		t.Fatalf("a restored lower checkpoint passed the independent floor: %v", err)
	}
}

func TestCheckpointStoreConcurrentUpdatesShareTheCommittedFloor(t *testing.T) {
	pin, signer, oldNote, oldFloor := storeFixture(t)
	directory := privateCheckpointTestDir(t)
	if err := InitializeCheckpointStore(directory, pin, oldNote, oldFloor); err != nil {
		t.Fatal(err)
	}
	type result struct {
		accepted TrustedCheckpoint
		err      error
	}
	results := make(chan result, 2)
	ready := make(chan struct{})
	var workers sync.WaitGroup
	for _, entry := range []string{"first proposal", "conflicting proposal"} {
		store, err := OpenCheckpointStore(directory, pin, oldFloor)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		leaf := Leaf([]byte(entry))
		root := [32]byte(tlog.NodeHash(tlog.Hash(oldFloor.RootHash), tlog.Hash(leaf)))
		note := signedCheckpoint(t, signer, storeFixtureOrigin, 2, root)
		workers.Go(func() {
			<-ready
			head, err := store.Advance(oldFloor, note, [][32]byte{leaf}, 2001)
			results <- result{head, err}
		})
	}
	close(ready)
	workers.Wait()
	close(results)
	winners, stale := 0, 0
	var winner CheckpointFloor
	for result := range results {
		if result.err == nil {
			winners++
			winner = result.accepted.Floor()
		} else if errors.Is(result.err, ErrCheckpointContinuity) {
			stale++
		} else {
			t.Fatalf("unexpected competing update result: %v", result.err)
		}
	}
	if winners != 1 || stale != 1 {
		t.Fatalf("committed %d heads and refused %d stale predecessors", winners, stale)
	}
	if persisted, err := OpenCheckpointStore(directory, pin, winner); err != nil {
		t.Fatalf("winning head was not persisted: %v", err)
	} else {
		persisted.Close()
	}
}

func TestCheckpointStoreRejectsUnsafeAndMalformedRetainedFiles(t *testing.T) {
	pin, _, signed, floor := storeFixture(t)
	for _, name := range []string{"directory-permissions", "state-permissions", "state-symlink",
		"state-hardlink", "lock-symlink", "malformed-state", "unsigned-state", "oversize-state"} {
		t.Run(name, func(t *testing.T) {
			directory := privateCheckpointTestDir(t)
			if err := InitializeCheckpointStore(directory, pin, signed, floor); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(directory, checkpointStateName)
			lock := filepath.Join(directory, checkpointLockName)
			alias := filepath.Join(directory, "alias")
			var err error
			switch name {
			case "directory-permissions":
				err = os.Chmod(directory, 0o755)
			case "state-permissions":
				err = os.Chmod(state, 0o644)
			case "state-symlink":
				if err := os.Rename(state, alias); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(alias, state)
			case "state-hardlink":
				err = os.Link(state, alias)
			case "lock-symlink":
				if err := os.Rename(lock, alias); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(alias, lock)
			case "malformed-state":
				raw, readErr := os.ReadFile(state)
				if readErr != nil {
					t.Fatal(readErr)
				}
				err = os.WriteFile(state, append(raw, '\n'), 0o600)
			case "unsigned-state":
				raw, marshalErr := json.Marshal(checkpointState{Version: checkpointStateVersion, Floor: floor, Note: []byte("unsigned note")})
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				err = os.WriteFile(state, raw, 0o600)
			case "oversize-state":
				err = os.WriteFile(state, bytes.Repeat([]byte{'x'}, maxCheckpointStateBytes+1), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if store, err := OpenCheckpointStore(directory, pin, floor); err == nil {
				store.Close()
				t.Fatal("unsafe or malformed storage opened as a trusted floor")
			}
		})
	}
}

func TestCheckpointStoreCommitsARefreshedHTTPSHead(t *testing.T) {
	signer, key := checkpointSigner(t, "store.example/log-key")
	pin, err := NewCheckpointPin(storeFixtureOrigin, key)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot, newRoot, tiles := tileFixture(t)
	floor := CheckpointFloor{storeFixtureOrigin, pin.LogID(), oldRoot, oldTileCheckpointSize, 2000}
	oldNote := signedCheckpoint(t, signer, storeFixtureOrigin, oldTileCheckpointSize, oldRoot)
	newNote := signedCheckpoint(t, signer, storeFixtureOrigin, newTileCheckpointSize, newRoot)
	directory := privateCheckpointTestDir(t)
	if err := InitializeCheckpointStore(directory, pin, oldNote, floor); err != nil {
		t.Fatal(err)
	}
	store, err := OpenCheckpointStore(directory, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fixtureTilePrefix+"/checkpoint" {
			w.Write(newNote)
		} else if data, ok := tiles[r.URL.Path]; ok {
			w.Write(data)
		} else {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	source, err := NewCheckpointTileSource(server.URL+fixtureTilePrefix, pin, roots)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := store.Refresh(context.Background(), source, floor, func() (uint64, error) {
		return 2001, nil
	})
	if err != nil || updated.Floor().TreeSize != newTileCheckpointSize ||
		updated.Floor().RootHash != newRoot {
		t.Fatalf("verified refresh was not committed: %v", err)
	}
	restarted, err := OpenCheckpointStore(directory, pin, updated.Floor())
	if err != nil {
		t.Fatalf("refresh could not be authenticated after restart: %v", err)
	}
	restarted.Close()
}

func TestCheckpointStorePrunesAndReauthenticatesItsRetainedChain(t *testing.T) {
	signer, key := checkpointSigner(t, "store.example/log-key")
	pin, err := NewCheckpointPin(storeFixtureOrigin, key)
	if err != nil {
		t.Fatal(err)
	}
	directory := privateCheckpointTestDir(t)
	var stored []tlog.Hash
	reader := tlog.HashReaderFunc(func(indices []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, 0, len(indices))
		for _, index := range indices {
			out = append(out, stored[index])
		}
		return out, nil
	})
	count := int64(maxCheckpointAncestors + 3)
	for i := range count {
		hashes, err := tlog.StoredHashes(i, []byte{byte(i)}, reader)
		if err != nil {
			t.Fatal(err)
		}
		stored = append(stored, hashes...)
	}
	roots := make([]CheckpointReference, count)
	for i := range roots {
		size := int64(i + 1)
		root, err := tlog.TreeHash(size, reader)
		if err != nil {
			t.Fatal(err)
		}
		roots[i] = CheckpointReference{uint64(size), [32]byte(root)}
	}
	floor := CheckpointFloor{storeFixtureOrigin, pin.LogID(), roots[0].RootHash, 1, 2000}
	first := signedCheckpoint(t, signer, storeFixtureOrigin, 1, floor.RootHash)
	if err := InitializeCheckpointStore(directory, pin, first, floor); err != nil {
		t.Fatal(err)
	}
	store, err := OpenCheckpointStore(directory, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, target := range roots[1:] {
		proof, err := tlog.ProveTree(int64(target.TreeSize), int64(floor.TreeSize), reader)
		if err != nil {
			t.Fatal(err)
		}
		path := make([][32]byte, len(proof))
		for i, sibling := range proof {
			path[i] = [32]byte(sibling)
		}
		next := signedCheckpoint(t, signer, storeFixtureOrigin, target.TreeSize, target.RootHash)
		accepted, err := store.Advance(floor, next, path, floor.ObservedAtSeconds+1)
		if err != nil {
			t.Fatalf("advance to %d: %v", target.TreeSize, err)
		}
		floor = accepted.Floor()
	}
	earliest := len(roots) - 1 - maxCheckpointAncestors
	for i, reference := range roots {
		_, err := store.Receipt(floor, reference)
		if (i >= earliest && err != nil) || (i < earliest && !errors.Is(err, ErrCheckpointReceipt)) {
			t.Fatalf("unexpected retention result for size %d: %v", reference.TreeSize, err)
		}
	}

	filename := filepath.Join(directory, checkpointStateName)
	wire, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var state checkpointState
	if err := json.Unmarshal(wire, &state); err != nil {
		t.Fatal(err)
	}
	state.Ancestors[len(state.Ancestors)-1].Proof[0] ^= 1
	altered, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, altered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Current(floor); !errors.Is(err, ErrCheckpointStore) {
		t.Fatalf("changed historical proof opened against an otherwise valid head: %v", err)
	}
}
