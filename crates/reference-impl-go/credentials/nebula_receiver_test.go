package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

var regenerateNebulaPin = flag.Bool("regenerate-nebula-publisher", false, "write the public receiver's publisher pin")

const nebulaVectors = "../../../spec/vectors/nebula-withdrawals"

func TestNebulaReceiverInventory(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x91}, 32))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pin := appendText([]byte{0xa6}, "v")
	pin = append(pin, 1)
	pin = appendBytes(appendText(pin, "mldsa"), ml.PublicKey().Bytes())
	pin = appendBytes(appendText(pin, "mlkem"), bytes.Repeat([]byte{0x38}, 1184))
	pin = appendBytes(appendText(pin, "x25519"), bytes.Repeat([]byte{0x39}, 32))
	pin = appendBytes(appendText(pin, "ed25519"), ed.Public().(ed25519.PublicKey))
	pin = appendText(appendText(pin, "site_did"), "did:web:publisher.example")
	if *regenerateNebulaPin {
		if err := os.WriteFile(filepath.Join(nebulaVectors, "publisher.cbor"), pin, 0644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join(nebulaVectors, name))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	lockedPin := read("publisher.cbor")
	if !bytes.Equal(lockedPin, pin) {
		t.Fatal("publisher pin encoder did not reproduce the locked pin")
	}
	empty := read("positive/empty.cbor")
	overlap := read("positive/overlap.cbor")
	deployment := [32]byte(bytes.Repeat([]byte{0x21}, 32))
	first, err := StageNebulaReceiver(empty, sha256.Sum256(empty), deployment, lockedPin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StageNebulaReceiver(empty, sha256.Sum256(overlap), deployment, pin); !errors.Is(err, ErrNebulaStage) {
		t.Fatalf("first-snapshot digest mismatch: %v", err)
	}
	extraPinField := append([]byte{0xa7}, pin[1:4]...)
	extraPinField = append(appendText(extraPinField, "xtra"), 0)
	extraPinField = append(extraPinField, pin[4:]...)
	for _, invalid := range [][]byte{extraPinField, pin[:len(pin)-1], make([]byte, maxPublisherPinBytes+1)} {
		if _, err := StageNebulaReceiver(empty, sha256.Sum256(empty), deployment, invalid); !errors.Is(err, ErrNebulaPublisher) {
			t.Fatalf("invalid pin: %v", err)
		}
	}

	current, err := first.Advance(overlap, deployment, pin)
	if err != nil {
		t.Fatal(err)
	}
	binding := current.PublisherBinding()
	if hex.EncodeToString(binding[:]) != "0a536b41b40ca052e070a26d2a123a39ae438e56c2c6dfe20d62c03a9cf978fc" {
		t.Fatal("publisher binding differs from the Python receiver's binding")
	}
	if _, err := first.Advance(read("negative/ml-corrupt.cbor"), deployment, pin); err == nil {
		t.Fatal("accepted an update with a corrupted ML-DSA signature")
	}
	digest := current.InventoryDigest()
	if hex.EncodeToString(digest[:]) != "c1f1dd71b1c23ce339efc7b96e32dcab8eb100ea0b071d4e7b6bacffb6df8b45" {
		t.Fatal("digest differs from the Python receiver's digest")
	}
	emptyDigest := first.InventoryDigest()
	if hex.EncodeToString(emptyDigest[:]) != "4768940c43a2f601632f950f5ca53b36a82d9b3786b50291674849948772a9d8" {
		t.Fatal("empty target differs from the Python receiver's digest")
	}
	if current.Snapshot().WithdrawnWithoutRecords != 2 {
		t.Fatal("incomplete inventory coverage was lost")
	}
	mutable := current.Snapshot()
	mutable.Fingerprints[0] = [32]byte{}
	if current.InventoryDigest() != digest {
		t.Fatal("snapshot changed through its exported copy")
	}
	repeated, err := current.Advance(overlap, deployment, pin)
	if err != nil || repeated.InventoryDigest() != digest {
		t.Fatalf("identical inventory did not replay: %v", err)
	}
	if _, err := current.Advance(empty, deployment, pin); !errors.Is(err, ErrNebulaRollback) {
		t.Fatalf("generation rollback: %v", err)
	}
	otherPin := bytes.Clone(pin)
	otherPin[len(otherPin)-1] = 'z'
	if _, err := current.Advance(overlap, deployment, otherPin); !errors.Is(err, ErrNebulaPublisher) {
		t.Fatalf("changed pin with unchanged keys: %v", err)
	}
	otherDeployment := deployment
	otherDeployment[0]++
	if _, err := current.Advance(overlap, otherDeployment, pin); !errors.Is(err, ErrNebulaPublisher) {
		t.Fatalf("changed deployment: %v", err)
	}
	for _, test := range []struct {
		name string
		edit func(*cose.NebulaWithdrawals)
		want error
	}{
		{"equal-generation-conflict", func(s *cose.NebulaWithdrawals) { s.WithdrawnWithoutRecords = 0 }, ErrNebulaConflict},
		{"successor-clears-deny", func(s *cose.NebulaWithdrawals) { s.Generation++; s.Fingerprints = s.Fingerprints[1:] }, ErrNebulaClear},
		{"successor-fills-missing-records", func(s *cose.NebulaWithdrawals) {
			s.Generation++
			s.WithdrawnWithoutRecords = 0
			newFingerprint := [32]byte(bytes.Repeat([]byte{0x33}, 32))
			s.Fingerprints = append(s.Fingerprints, newFingerprint)
		}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := current.Snapshot()
			test.edit(&candidate)
			wire, err := cose.SignNebulaWithdrawals(candidate, ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			next, err := current.Advance(wire, deployment, pin)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if test.want == nil && (next.Snapshot().Generation != candidate.Generation ||
				next.Snapshot().WithdrawnWithoutRecords != 0 || len(next.Snapshot().Fingerprints) != 3) {
				t.Fatal("approved successor was not retained")
			}
		})
	}
}
