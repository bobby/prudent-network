package credentials

import (
	"bytes"
	"crypto/ed25519"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

var regenerateStatusIndex = flag.Bool("regenerate-status-index", false, "write the signed status index fixtures")

const statusIndexVectors = "../../../spec/vectors/status-index"

func TestStatusSnapshotVectors(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x63}, ed25519.SeedSize))
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	empty := StatusSnapshot{Issuer: "did:web:site-a.example", SnapshotAtMS: 1_700_000_000_000}
	index := empty
	index.Buckets = []SnapshotBucketEntry{
		{Bucket: 1, Frozen: true, MerkleRoot: [32]byte{0x11}, URL: "https://site-a.example/status/1.cbor"},
		{Bucket: 2, MerkleRoot: [32]byte{0x22}, URL: "https://site-a.example/status/2.cbor"},
	}
	index.RoughtimeProof = []byte{0x61, 0x62}
	catalogue := StatusCatalogueID(repeatedBytes32(0xC1))
	binding, err := catalogue.bind(index.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := index.Encode()
	if err != nil {
		t.Fatal(err)
	}
	emptyWire, err := SignStatusSnapshot(empty, catalogue, key)
	if err != nil {
		t.Fatal(err)
	}
	indexWire, err := SignStatusSnapshot(index, catalogue, key)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(old, replacement []byte) []byte {
		t.Helper()
		if bytes.Count(payload, old) != 1 {
			t.Fatal("fixture mutation did not identify a unique field")
		}
		return bytes.Replace(payload, old, replacement, 1)
	}
	wrap := func(body []byte, purpose string) []byte {
		t.Helper()
		env, err := cose.Sign(cose.Sign1, body, purpose, binding[:], key, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	duplicate := mutate([]byte("\x66bucket\x02"), []byte("\x66bucket\x01"))
	unknown := append([]byte{0xa7}, payload[1:4]...)
	unknown = append(appendText(unknown, "x"), 0)
	unknown = append(unknown, payload[4:]...)
	wrongBool := mutate([]byte("\x66frozen\xf5"), []byte("\x66frozen\x01"))
	for _, fixture := range []struct {
		name string
		wire []byte
	}{
		{"root-ed25519.bin", pin[:]},
		{"empty.cose", emptyWire},
		{"indexed.cose", indexWire},
		{"negative/duplicate-bucket.cose", wrap(duplicate, statusSnapshotPurpose)},
		{"negative/unknown-field.cose", wrap(unknown, statusSnapshotPurpose)},
		{"negative/integer-bool.cose", wrap(wrongBool, statusSnapshotPurpose)},
		{"negative/wrong-purpose.cose", wrap(payload, "status-bucket")},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			path := filepath.Join(statusIndexVectors, fixture.name)
			if *regenerateStatusIndex {
				if err := os.WriteFile(path, fixture.wire, 0644); err != nil {
					t.Fatal(err)
				}
			}
			wire, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(wire, fixture.wire) {
				t.Fatal("fixture differs from the Go producer")
			}
			if fixture.name == "root-ed25519.bin" {
				return
			}
			verified, err := VerifyStatusSnapshot(wire, index.Issuer, catalogue, pin)
			switch fixture.name {
			case "empty.cose", "indexed.cose":
				if err != nil {
					t.Fatal(err)
				}
				encoded, err := SignStatusSnapshot(verified, catalogue, key)
				if err != nil || !bytes.Equal(encoded, wire) {
					t.Fatalf("signed index did not round-trip: %v", err)
				}
			default:
				if err == nil {
					t.Fatal("verified invalid signed status index")
				}
			}
		})
	}
	if _, err := VerifyStatusSnapshot(indexWire, "did:web:other.example", catalogue, pin); err == nil {
		t.Fatalf("unexpected result for another issuer: %v", err)
	}
	otherCatalogue := catalogue
	otherCatalogue[31] ^= 1
	if _, err := VerifyStatusSnapshot(indexWire, index.Issuer, otherCatalogue, pin); err == nil {
		t.Fatal("accepted snapshot from a different catalogue using the same keys")
	}
	if _, err := VerifyStatusSnapshot(wrap(payload, statusSnapshotPurpose), index.Issuer, StatusCatalogueID{}, pin); err == nil {
		t.Fatal("accepted an unconfigured catalogue")
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x64}, ed25519.SeedSize))
	if _, err := VerifyStatusSnapshot(indexWire, index.Issuer, catalogue, [32]byte(other.Public().(ed25519.PublicKey))); err == nil {
		t.Fatal("verified the snapshot with a different Site pin")
	}
}
