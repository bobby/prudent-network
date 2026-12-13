package transparency

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const checkpointCorpus = "../../../spec/vectors/checkpoint"

func TestCheckpointCorpusThroughPinnedProfile(t *testing.T) {
	type witness struct {
		Name           string
		VerifierKey    string `json:"verifier_key"`
		ExpectedOrigin string `json:"expected_origin"`
		Note           string
		LogID          string `json:"log_id"`
		RootHash       string `json:"root_hash"`
		TreeSize       uint64 `json:"tree_size"`
		WantPin        bool   `json:"want_pin"`
		WantCheckpoint bool   `json:"want_checkpoint"`
	}
	for _, file := range []string{"go-witnesses.json", "rust-witnesses.json"} {
		data, err := os.ReadFile(filepath.Join(checkpointCorpus, file))
		if err != nil {
			t.Fatal(err)
		}
		var witnesses []witness
		if err := json.Unmarshal(data, &witnesses); err != nil || len(witnesses) == 0 {
			t.Fatalf("could not read %s: %v", file, err)
		}
		for _, w := range witnesses {
			t.Run(file+"/"+w.Name, func(t *testing.T) {
				pin, err := NewCheckpointPin(w.ExpectedOrigin, w.VerifierKey)
				if (err == nil) != w.WantPin {
					t.Fatalf("pin result: %v", err)
				}
				if err != nil {
					return
				}
				logID := pin.LogID()
				if hex.EncodeToString(logID[:]) != w.LogID {
					t.Fatal("full pinned log ID differs from the fixture")
				}
				const observed = 1234
				floor, err := pin.verify([]byte(w.Note), observed)
				if (err == nil) != w.WantCheckpoint {
					t.Fatalf("checkpoint result: %v", err)
				}
				if err != nil {
					return
				}
				if floor.Origin != w.ExpectedOrigin || floor.TreeSize != w.TreeSize ||
					hex.EncodeToString(floor.RootHash[:]) != w.RootHash || floor.ObservedAtSeconds != observed {
					t.Fatalf("wrong or re-timestamped checkpoint: %#v", floor)
				}
				restored, err := pin.Restore([]byte(w.Note), floor)
				if err != nil || !restored.ValidAt(observed*1000) ||
					restored.ValidAt((observed+checkpointLifetimeSeconds)*1000) {
					t.Fatalf("restore did not preserve the freshness window: %v", err)
				}
			})
		}
	}
}

func checkpointSigner(t *testing.T, name string) (note.Signer, string) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x71}, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	key, err := note.NewEd25519VerifierKey(name, pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, verifier.KeyHash(),
		base64.StdEncoding.EncodeToString(append([]byte{1}, seed...))))
	if err != nil {
		t.Fatal(err)
	}
	return signer, key
}

func signedCheckpoint(t *testing.T, signer note.Signer, origin string, size uint64, root [32]byte) []byte {
	t.Helper()
	text := fmt.Sprintf("%s\n%d\n%s\n", origin, size, base64.StdEncoding.EncodeToString(root[:]))
	wire, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestCheckpointAdvanceNeedsAnExactRetainedFloorAndAppendOnlyProof(t *testing.T) {
	const origin = "community.example/log"
	signer, key := checkpointSigner(t, "community.example/log-key")
	pin, err := NewCheckpointPin(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot := Leaf([]byte("old"))
	sibling := Leaf([]byte("new"))
	newRoot := [32]byte(tlog.NodeHash(tlog.Hash(oldRoot), tlog.Hash(sibling)))
	floor := CheckpointFloor{origin, pin.LogID(), oldRoot, 1, 2000}
	oldNote := signedCheckpoint(t, signer, origin, 1, oldRoot)
	newNote := signedCheckpoint(t, signer, origin, 2, newRoot)
	old, err := pin.Restore(oldNote, floor)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		note  []byte
		proof [][32]byte
		time  uint64
	}{
		{"missing-proof", newNote, nil, 2001},
		{"wrong-proof", newNote, [][32]byte{oldRoot}, 2001},
		{"extended-proof", newNote, [][32]byte{sibling, oldRoot}, 2001},
		{"clock-regression", newNote, [][32]byte{sibling}, 1999},
		{"same-size-fork", signedCheckpoint(t, signer, origin, 1, sibling), nil, 2001},
		{"missing-signatures", []byte(origin + "\n0\n\n"), nil, 2001},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := pin.Observe(old, test.note, test.proof, test.time); err == nil {
				t.Fatal("invalid checkpoint progression accepted")
			}
		})
	}
	updated, err := pin.Observe(old, newNote, [][32]byte{sibling}, 2001)
	if err != nil || updated.Floor().TreeSize != 2 || updated.Floor().ObservedAtSeconds != 2001 {
		t.Fatalf("a valid append-only advance failed: %v", err)
	}
	refreshed, err := pin.Observe(updated, newNote, nil, 2001+checkpointLifetimeSeconds)
	if err != nil || refreshed.Floor() != updated.Floor() ||
		refreshed.ValidAt((2001+checkpointLifetimeSeconds)*1000) {
		t.Fatalf("replay refreshed an expired checkpoint: %v", err)
	}
	if _, err := pin.Observe(updated, oldNote, nil, 2002); err == nil {
		t.Fatal("checkpoint rollback accepted")
	}
	if _, err := pin.Restore(oldNote, updated.Floor()); err == nil {
		t.Fatal("restore accepted the previous head with the newer independent floor")
	}
	aliasPin, err := NewCheckpointPin("other.example/log", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aliasPin.Observe(old, signedCheckpoint(t, signer, "other.example/log", 2, newRoot),
		[][32]byte{sibling}, 2001); err == nil {
		t.Fatal("a reused verifier key moved the retained head into another origin")
	}
}

func TestNonPowerOfTwoConsistencyProofsAgainstGoLogOracle(t *testing.T) {
	var hashes []tlog.Hash
	reader := tlog.HashReaderFunc(func(indices []int64) ([]tlog.Hash, error) {
		result := make([]tlog.Hash, 0, len(indices))
		for _, index := range indices {
			result = append(result, hashes[index])
		}
		return result, nil
	})
	for index := range int64(18) {
		stored, err := tlog.StoredHashes(index, []byte{byte(index)}, reader)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, stored...)
	}
	for newSize := int64(2); newSize <= 18; newSize++ {
		newRoot, err := tlog.TreeHash(newSize, reader)
		if err != nil {
			t.Fatal(err)
		}
		for oldSize := int64(1); oldSize < newSize; oldSize++ {
			oldRoot, err := tlog.TreeHash(oldSize, reader)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := tlog.ProveTree(newSize, oldSize, reader)
			if err != nil {
				t.Fatal(err)
			}
			path := make([][32]byte, len(proof))
			for i, hash := range proof {
				path[i] = [32]byte(hash)
			}
			old := CheckpointFloor{TreeSize: uint64(oldSize), RootHash: [32]byte(oldRoot)}
			next := CheckpointFloor{TreeSize: uint64(newSize), RootHash: [32]byte(newRoot)}
			if !verifyConsistency(old, next, path) {
				t.Fatalf("valid %d -> %d edge refused", oldSize, newSize)
			}
			path[0][0] ^= 1
			if verifyConsistency(old, next, path) {
				t.Fatalf("corrupt %d -> %d edge accepted", oldSize, newSize)
			}
		}
	}
}
