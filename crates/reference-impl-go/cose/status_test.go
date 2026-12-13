// Test-only status shape, lifetime and publication-transition oracle (ADR-0101).
// This is not the full Go credential authorization implementation (#74).
package cose

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const statusDir = "../../../spec/vectors/status-list"

type statusClaim struct {
	generation, issued, until, size uint64
	frozen                          bool
	bits                            []byte
	digest                          [32]byte
}

func statusPayload(wire []byte) (statusClaim, error) {
	var out statusClaim
	m, e := flat(wire)
	if e != nil || len(m) != 10 {
		return out, errFlat
	}
	for _, key := range []string{"v", "bucket", "size", "issued_at", "valid_until", "generation"} {
		v, ok := m[key]
		if !ok || v.kind != 0 {
			return out, errFlat
		}
	}
	if m["v"].number != 1 || m["bucket"].number != 7 || m["bucket_url"].kind != 3 || string(m["bucket_url"].data) != "https://site-a.example/opaque-status" ||
		m["issuer_did"].kind != 3 || string(m["issuer_did"].data) != "did:web:site-a.example" || m["size"].number != 8 || m["frozen"].kind != 7 || m["bitstring"].kind != 2 {
		return out, errFlat
	}
	out.generation = m["generation"].number
	out.issued = m["issued_at"].number
	out.until = m["valid_until"].number
	out.size = m["size"].number
	out.frozen = m["frozen"].number == 21
	if out.until <= out.issued || out.until-out.issued > 86400000 {
		return out, errors.New("signed status interval")
	}
	reader, err := gzip.NewReader(bytes.NewReader(m["bitstring"].data))
	if err != nil {
		return out, err
	}
	defer reader.Close()
	out.bits, err = io.ReadAll(io.LimitReader(reader, 2))
	if err != nil || len(out.bits) != 1 {
		return out, errFlat
	}
	out.digest = sha256.Sum256(wire)
	return out, nil
}
func acceptStatus(next statusClaim, previous *statusClaim, now uint64) bool {
	if now < next.issued || now >= next.until {
		return false
	}
	if previous == nil {
		return true
	}
	if next.generation < previous.generation || next.issued < previous.issued || next.size != previous.size || (previous.frozen && !next.frozen) ||
		(next.generation == previous.generation && next.digest != previous.digest) {
		return false
	}
	for i, old := range previous.bits {
		if old & ^next.bits[i] != 0 {
			return false
		}
	}
	return true
}
func TestIndependentSignedStatusFreshness(t *testing.T) {
	pk, err := os.ReadFile(filepath.Join(statusDir, "synthetic-issuer-ed25519.hex"))
	if err != nil {
		t.Fatal(err)
	}
	key := unhex(t, strings.TrimSpace(string(pk)))
	read := func(name string) (statusClaim, error) {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join(statusDir, name))
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := Decode(wire, Sign1, 65536)
		if err != nil {
			t.Fatal(err)
		}
		if err = envelope.Verify("status-bucket", nil, key, nil); err != nil {
			t.Fatalf("%s: signature: %v", name, err)
		}
		return statusPayload(envelope.Payload)
	}
	var previous *statusClaim
	for generation, name := range []string{"bucket-valid", "bucket-revoked", "bucket-refreshed"} {
		claim, err := read("positive/" + name + ".cbor")
		if err != nil {
			t.Fatal(name, err)
		}
		var wantBits byte
		if generation > 0 {
			wantBits = 0x80
		}
		if claim.generation != uint64(generation) || claim.bits[0] != wantBits {
			t.Fatalf("%s: unexpected generation or expanded revocation bits", name)
		}
		if !acceptStatus(claim, previous, claim.issued) || !acceptStatus(claim, previous, claim.until-1) || acceptStatus(claim, previous, claim.issued-1) || acceptStatus(claim, previous, claim.until) {
			t.Fatal("freshness boundary", name)
		}
		copy := claim
		previous = &copy
	}
	paths, err := filepath.Glob(filepath.Join(statusDir, "negative", "*.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		claim, err := read("negative/" + name)
		if name == "bucket-cleared-revocation.cbor" {
			revoked, e := read("positive/bucket-revoked.cbor")
			if e != nil || err != nil || acceptStatus(claim, &revoked, claim.issued) {
				t.Fatal("revocation resurrection accepted")
			}
		} else if err == nil {
			t.Fatal("invalid signed status accepted", name)
		}
	}
}
