package credentials

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var regenerateAdmissionSnapshot = flag.Bool("regenerate-admission-snapshot", false, "write the local admission snapshot vectors")

const admissionSnapshotVectors = "../../../spec/vectors/admission-snapshot"

func TestAdmissionSnapshotVectors(t *testing.T) {
	const (
		capturedAt = 1_700_000_000_000
		issuer     = "did:web:site-a.example"
		url        = "https://site-a.example/opaque-status"
		ambiguous  = "https://site-a.example/ambiguous"
	)
	bucket, err := os.ReadFile("../../../spec/vectors/status-list/positive/bucket-revoked.cbor")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := AdmissionSnapshot{LogID: [32]byte(bytes.Repeat([]byte{0x45}, 32)), CapturedAtMS: capturedAt}
	encode := func(value AdmissionSnapshot) []byte {
		t.Helper()
		wire, err := value.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	empty := encode(snapshot)
	snapshot.Buckets = []AdmissionSnapshotBucket{{URL: url, Envelope: bucket}}
	populated := encode(snapshot)

	entry := appendText(appendText([]byte{0xa2}, "url"), url)
	entry = appendBytes(appendText(entry, "envelope"), bucket)
	duplicate := snapshot
	duplicate.Buckets = append(duplicate.Buckets, AdmissionSnapshotBucket{ambiguous, bucket}, AdmissionSnapshotBucket{ambiguous, bucket})
	extra := append([]byte{0xa3}, appendText(nil, "x")...)
	extra = append(extra, 0)
	extra = append(extra, entry[1:]...)
	noncanonical := append(bytes.Clone(empty[:3]), 0x18, 0x01)
	noncanonical = append(noncanonical, empty[4:]...)

	for _, fixture := range []struct {
		name string
		wire []byte
		want int
	}{
		{"empty.cbor", empty, 0},
		{"revoked.cbor", populated, 1},
		{"ambiguous-url.cbor", encode(duplicate), 3},
		{"negative/extra-entry-field.cbor", bytes.Replace(populated, entry, extra, 1), -1},
		{"negative/noncanonical-version.cbor", noncanonical, -1},
		{"negative/truncated.cbor", populated[:len(populated)-1], -1},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			path := filepath.Join(admissionSnapshotVectors, fixture.name)
			if *regenerateAdmissionSnapshot {
				if err := os.WriteFile(path, fixture.wire, 0644); err != nil {
					t.Fatal(err)
				}
			}
			wire, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(wire, fixture.wire) {
				t.Fatalf("fixture differs from the Go producer: %v", err)
			}
			decoded, err := DecodeAdmissionSnapshot(wire)
			if fixture.want < 0 {
				if !errors.Is(err, ErrClaim) {
					t.Fatalf("invalid snapshot: %v", err)
				}
				return
			}
			if err != nil || len(decoded.Buckets) != fixture.want || decoded.LogID != snapshot.LogID ||
				decoded.CapturedAtMS != capturedAt || !bytes.Equal(encode(decoded), wire) {
				t.Fatalf("snapshot did not round-trip: %v", err)
			}
			if len(decoded.Buckets) == 0 {
				return
			}

			_, _, keys := fixtureKeys(t, 0x50)
			seed, err := decoded.EnvelopeFor(url)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decoded.EnvelopeFor(ambiguous); !errors.Is(err, ErrSnapshotBucketUnavailable) {
				t.Fatalf("ambiguous or missing bucket was usable: %v", err)
			}
			ref := StatusReference{URL: url, Bucket: 7}
			observed, err := VerifyStatusBucket(seed, issuer, ref, keys.Ed25519, capturedAt, nil)
			if err != nil {
				t.Fatal(err)
			}
			if revoked, err := observed.Revoked(issuer, ref, capturedAt); err != nil || !revoked {
				t.Fatalf("embedded revocation = %v, %v", revoked, err)
			}
		})
	}

	if _, err := DecodeAdmissionSnapshot(make([]byte, maxAdmissionSnapshotBytes+1)); !errors.Is(err, ErrClaim) {
		t.Fatalf("over-cap snapshot: %v", err)
	}
}
