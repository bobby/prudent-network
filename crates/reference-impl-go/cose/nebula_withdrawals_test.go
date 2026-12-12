package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

var regenerateNebula = flag.Bool("regenerate-nebula-withdrawals", false, "write the public ADR-0151 witnesses")

const nebulaWitnessDir = "../../../spec/vectors/nebula-withdrawals"

func repeatedByte(value byte) [32]byte {
	var result [32]byte
	for i := range result {
		result[i] = value
	}
	return result
}

func TestNebulaWithdrawalWitnesses(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x91}, 32))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x92}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deployment := repeatedByte(0x21)
	otherDeployment := repeatedByte(0x22)
	edPub := ed.Public().(ed25519.PublicKey)
	mlPub := ml.PublicKey().Bytes()

	checkFile := func(t *testing.T, path string, produced []byte) []byte {
		t.Helper()
		path = filepath.Join(nebulaWitnessDir, path+".cbor")
		if *regenerateNebula {
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, produced, 0644); err != nil {
				t.Fatal(err)
			}
		}
		locked, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(locked, produced) {
			t.Fatal("independent fixture generation differs from locked bytes")
		}
		return locked
	}

	empty := NebulaWithdrawals{Deployment: deployment, Fingerprints: [][32]byte{}}
	overlap := NebulaWithdrawals{
		Deployment:              deployment,
		Generation:              0x0100000001,
		WithdrawnWithoutRecords: 2,
		Fingerprints:            [][32]byte{repeatedByte(0x31), repeatedByte(0x32)},
	}
	for _, fixture := range []struct {
		name     string
		snapshot NebulaWithdrawals
	}{{"empty", empty}, {"overlap", overlap}} {
		t.Run(fixture.name, func(t *testing.T) {
			produced, err := SignNebulaWithdrawals(fixture.snapshot, ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			locked := checkFile(t, "positive/"+fixture.name, produced)
			verified, err := VerifyNebulaWithdrawals(locked, deployment, edPub, mlPub)
			if err != nil || !reflect.DeepEqual(verified, fixture.snapshot) {
				t.Fatalf("unexpected verified snapshot: %+v, %v", verified, err)
			}
			if _, err := VerifyNebulaWithdrawals(locked, otherDeployment, edPub, mlPub); err == nil {
				t.Fatal("accepted wrong configured deployment")
			}
		})
	}

	payload, err := overlap.encode()
	if err != nil {
		t.Fatal(err)
	}
	// The manifest layout is compact and ordered. Clone before mutating each witness.
	const deploymentOffset = 6
	const fingerprintsOffsetFromEnd = 64
	wrongPayloadDeployment := bytes.Clone(payload)
	copy(wrongPayloadDeployment[deploymentOffset:], otherDeployment[:])
	unsorted := bytes.Clone(payload)
	copy(unsorted[len(unsorted)-fingerprintsOffsetFromEnd:], overlap.Fingerprints[1][:])
	copy(unsorted[len(unsorted)-32:], overlap.Fingerprints[0][:])
	duplicate := bytes.Clone(payload)
	copy(duplicate[len(duplicate)-32:], overlap.Fingerprints[0][:])
	emptyPayload, err := empty.encode()
	if err != nil {
		t.Fatal(err)
	}
	// Replace the empty bstr with a valid one-byte bstr, which is not a fingerprint.
	shortFingerprint := append(bytes.Clone(emptyPayload[:len(emptyPayload)-1]), 0x41, 0xab)
	// Encode the final map key (4) using a non-shortest unsigned integer.
	noncanonical := append(bytes.Clone(emptyPayload[:len(emptyPayload)-2]), 0x18, 4, 0x40)
	unknownField := bytes.Clone(emptyPayload)
	unknownField[len(unknownField)-2] = 5
	fixtures := []struct {
		name    string
		payload []byte
		purpose string
		binding [32]byte
		corrupt string
	}{
		{"wrong-purpose", payload, "bootstrap-list", deployment, ""},
		{"wrong-context", payload, nebulaPurpose, otherDeployment, ""},
		{"wrong-deployment", wrongPayloadDeployment, nebulaPurpose, deployment, ""},
		{"unsorted", unsorted, nebulaPurpose, deployment, ""},
		{"duplicate", duplicate, nebulaPurpose, deployment, ""},
		{"partial-fingerprint", shortFingerprint, nebulaPurpose, deployment, ""},
		{"noncanonical-key", noncanonical, nebulaPurpose, deployment, ""},
		{"unknown-key", unknownField, nebulaPurpose, deployment, ""},
		{"ed-corrupt", payload, nebulaPurpose, deployment, "ed"},
		{"ml-corrupt", payload, nebulaPurpose, deployment, "ml"},
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			envelope, err := Sign(Hybrid44, fixture.payload, fixture.purpose, fixture.binding[:], ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			switch fixture.corrupt {
			case "ed":
				envelope.EdSignature[0] ^= 1
			case "ml":
				envelope.MLSignature[0] ^= 1
			}
			produced, err := envelope.Encode()
			if err != nil {
				t.Fatal(err)
			}
			locked := checkFile(t, "negative/"+fixture.name, produced)
			if _, err := VerifyNebulaWithdrawals(locked, deployment, edPub, mlPub); err == nil {
				t.Fatal("accepted a rejected withdrawal witness")
			}
		})
	}
}

func TestNebulaWithdrawalFingerprintCapacity(t *testing.T) {
	rows := make([][32]byte, MaxNebulaFingerprints)
	for index := range rows {
		binary.BigEndian.PutUint32(rows[index][:], uint32(index))
	}
	snapshot := NebulaWithdrawals{Deployment: repeatedByte(0x21), Fingerprints: rows}
	encoded, err := snapshot.encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeNebulaWithdrawals(encoded)
	if err != nil || !reflect.DeepEqual(decoded, snapshot) {
		t.Fatalf("maximum bounded snapshot failed: %v", err)
	}
	snapshot.Fingerprints = append(snapshot.Fingerprints, repeatedByte(0xff))
	if _, err := snapshot.encode(); err == nil {
		t.Fatal("accepted an oversized snapshot")
	}
}
