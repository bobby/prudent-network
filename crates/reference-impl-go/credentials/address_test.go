package credentials

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

const addressCorpus = "../../../spec/vectors/address"

type localAddressVector struct {
	seed      [32]byte
	wrongSeed [32]byte
	gid       [5]byte
	expected  [16]byte
}

func readLocalAddressVector(t *testing.T, path, scenario string) localAddressVector {
	t.Helper()
	wire, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var fixture localAddressVector
	reader := claimReader{wire: wire}
	fields := uint64(5)
	if scenario != "" {
		fields++
	}
	if scenario == "wrong-keyset" {
		fields++
	}
	reader.exact(5, fields, "address fixture")
	reader.key("v")
	reader.exact(0, 1, "version")
	reader.key("gid")
	reader.fixedBytes(fixture.gid[:], "network GID")
	reader.key("mode")
	reader.key("rfc4193")
	reader.key("seed")
	reader.fixedBytes(fixture.seed[:], "seed")
	if scenario != "" {
		reader.key("scenario")
		reader.key(scenario)
	}
	if scenario == "wrong-keyset" {
		reader.key("wrong_seed")
		reader.fixedBytes(fixture.wrongSeed[:], "wrong seed")
	}
	reader.key("expected_address")
	reader.fixedBytes(fixture.expected[:], "expected address")
	if reader.err != nil || reader.pos != len(wire) {
		t.Fatalf("invalid address fixture %s: %v", path, reader.err)
	}
	return fixture
}

func deriveLocalFixtureAddress(t *testing.T, seed [32]byte, gid [5]byte) [16]byte {
	t.Helper()
	_, _, keys := fixtureKeysFromSeed(t, seed[:])
	keyMaterial := bytes.Join([][]byte{keys.Ed25519[:], keys.MLDSA[:], keys.X25519[:], keys.MLKEM[:]}, nil)
	salt := append(gid[:], "mesh-routing-v1-iid"...)
	iid, err := hkdf.Key(sha256.New, keyMaterial, salt, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	var address [16]byte
	address[0] = 0xfd
	copy(address[1:6], gid[:])
	copy(address[6:], iid)
	return address
}

func TestUniqueLocalAddressCorpus(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(addressCorpus, "positive", "rfc4193-*.cbor"))
	if err != nil || len(files) != 5 {
		t.Fatalf("ULA corpus: got %d files, %v", len(files), err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			fixture := readLocalAddressVector(t, file, "")
			if got := deriveLocalFixtureAddress(t, fixture.seed, fixture.gid); got != fixture.expected {
				t.Fatalf("derived address %x, expected %x", got, fixture.expected)
			}
		})
	}
	t.Run("wrong-keyset", func(t *testing.T) {
		fixture := readLocalAddressVector(t, filepath.Join(addressCorpus, "negative", "wrong-keyset-001.cbor"), "wrong-keyset")
		if deriveLocalFixtureAddress(t, fixture.seed, fixture.gid) == fixture.expected {
			t.Fatal("address matched the wrong identity")
		}
		if deriveLocalFixtureAddress(t, fixture.wrongSeed, fixture.gid) != fixture.expected {
			t.Fatal("address did not match the fixture's alternate identity")
		}
	})
	t.Run("wrong-gid", func(t *testing.T) {
		fixture := readLocalAddressVector(t, filepath.Join(addressCorpus, "negative", "wrong-gid-001.cbor"), "wrong-gid")
		if deriveLocalFixtureAddress(t, fixture.seed, fixture.gid) == fixture.expected {
			t.Fatal("address matched a different network")
		}
		addressGID := [5]byte(fixture.expected[1:6])
		if deriveLocalFixtureAddress(t, fixture.seed, addressGID) != fixture.expected {
			t.Fatal("address did not match the alternate network in its prefix")
		}
	})
}
