package credentials

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestSignedStatusBucketByteEquality(t *testing.T) {
	const (
		issued   = 1_700_000_000_000
		validity = 86_400_000
		// These input members are the published gzip representations. Go's
		// status oracle checks their expanded bits separately.
		clear   = "1f8b08000000000000ff6300008def02d201000000"
		revoked = "1f8b08000000000000ff6b0000ad6cba3f01000000"
	)
	issuer, _, _ := fixtureKeys(t, 0x50)
	for _, fixture := range []struct {
		name       string
		issuedAt   uint64
		generation uint64
		compressed string
	}{
		{"bucket-valid", issued, 0, clear},
		{"bucket-revoked", issued, 1, revoked},
		{"bucket-refreshed", issued + validity, 2, revoked},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			bitstring, err := hex.DecodeString(fixture.compressed)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := (StatusBucketClaim{
				Issuer: "did:web:site-a.example", URL: "https://site-a.example/opaque-status",
				Bucket: 7, Size: 8, IssuedAtMS: fixture.issuedAt, ValidUntilMS: fixture.issuedAt + validity,
				Generation: fixture.generation, Compressed: bitstring,
			}).Encode()
			if err != nil {
				t.Fatal(err)
			}

			envelope, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, issuer, nil)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := envelope.Encode()
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("../../../spec/vectors/status-list/positive", fixture.name+".cbor"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(wire, want) {
				t.Fatal("Go status bucket envelope differs from the locked Rust fixture")
			}
		})
	}
}

func TestVerifyStatusBucketLockedCorpus(t *testing.T) {
	const (
		dir    = "../../../spec/vectors/status-list"
		issuer = "did:web:site-a.example"
		issued = 1_700_000_000_000
	)
	ref := StatusReference{URL: "https://site-a.example/opaque-status", Bucket: 7}
	read := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(read("synthetic-issuer-ed25519.hex"))))
	if err != nil || len(pub) != 32 {
		t.Fatal("invalid fixture key", err)
	}
	key := [32]byte(pub)
	var previous *StatusObservation
	for i, name := range []string{"bucket-valid", "bucket-revoked", "bucket-refreshed"} {
		wire := read("positive/" + name + ".cbor")
		at := uint64(issued)
		if i == 2 {
			at += maxStatusValidityMS
		}
		status, err := VerifyStatusBucket(wire, issuer, ref, key, at, previous)
		if err != nil {
			t.Fatal(name, err)
		}
		if _, err := VerifyStatusBucket(wire, issuer, ref, key, at-1, nil); !errors.Is(err, ErrTime) {
			t.Fatal("accepted before issuance", name, err)
		}
		if _, err := VerifyStatusBucket(wire, issuer, ref, key, at+maxStatusValidityMS, previous); !errors.Is(err, ErrTime) {
			t.Fatal("accepted at exclusive expiry", name, err)
		}
		if got, err := status.Revoked(issuer, ref, at+maxStatusValidityMS-1); err != nil || got != (i != 0) {
			t.Fatalf("%s revocation = %v, %v", name, got, err)
		}
		if _, err := status.Revoked(issuer, ref, at+maxStatusValidityMS); !errors.Is(err, ErrTime) {
			t.Fatal("read at exclusive expiry", name, err)
		}
		if i == 1 {
			wire := read("negative/bucket-cleared-revocation.cbor")
			if _, err := VerifyStatusBucket(wire, issuer, ref, key, at, nil); err != nil {
				t.Fatal("cleared-revocation witness must be well-formed and signed", err)
			}
			if _, err := VerifyStatusBucket(wire, issuer, ref, key, at, &status); !errors.Is(err, ErrStatusRollback) {
				t.Fatal("cleared-revocation witness did not fail rollback check", err)
			}
		}
		previous = &status
	}
	files, err := filepath.Glob(filepath.Join(dir, "negative/*.cbor"))
	if err != nil || len(files) == 0 {
		t.Fatal("missing status negatives", err)
	}
	for _, path := range files {
		name := filepath.Base(path)
		if name == "bucket-cleared-revocation.cbor" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyStatusBucket(read("negative/"+name), issuer, ref, key, issued, nil); err == nil {
				t.Fatal("accepted negative status fixture")
			}
		})
	}
}

func TestStatusObservationBindsIssuerReferenceAndHistory(t *testing.T) {
	const issuer = "did:web:site.example"
	ref := StatusReference{URL: "https://site.example/status", Bucket: 8, Index: 9}
	secret, _, keys := fixtureKeys(t, 0x50)
	_, _, otherKeys := fixtureKeys(t, 0x51)
	gzipBits := func(bits []byte) []byte {
		t.Helper()
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		if _, err := w.Write(bits); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	base := StatusBucketClaim{Issuer: issuer, URL: ref.URL, Bucket: ref.Bucket, Size: 10,
		Frozen: true, IssuedAtMS: 10, ValidUntilMS: 200, Generation: 6,
		Compressed: gzipBits([]byte{0, 0x40})}
	sign := func(c StatusBucketClaim) []byte {
		t.Helper()
		payload, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		env, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, secret, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	wire := sign(base)
	accepted, err := VerifyStatusBucket(wire, issuer, ref, keys.Ed25519, 40, nil)
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err := accepted.Revoked(issuer, ref, 40); err != nil || !revoked {
		t.Fatalf("MSB-first second-byte bit: %v, %v", revoked, err)
	}
	if _, err := VerifyStatusBucket(wire, issuer, ref, keys.Ed25519, 40, &accepted); err != nil {
		t.Fatal("identical valid observation", err)
	}
	if _, err := VerifyStatusBucket(wire, issuer, ref, keys.Ed25519, 39, &accepted); !errors.Is(err, ErrStatusRollback) {
		t.Fatal("earlier observation time", err)
	}
	if _, err := VerifyStatusBucket(wire, issuer, ref, otherKeys.Ed25519, 40, nil); err == nil {
		t.Fatal("wrong signer accepted")
	}
	for _, c := range []struct {
		name, issuer string
		ref          StatusReference
		want         error
	}{
		{"issuer", "did:web:another.example", ref, ErrStatusReference},
		{"URL", issuer, StatusReference{URL: ref.URL + "/", Bucket: ref.Bucket}, ErrStatusReference},
		{"bucket", issuer, StatusReference{URL: ref.URL, Bucket: ref.Bucket + 1}, ErrStatusReference},
		{"index", issuer, StatusReference{URL: ref.URL, Bucket: ref.Bucket, Index: 10}, ErrStatusIndex},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := VerifyStatusBucket(wire, c.issuer, c.ref, keys.Ed25519, 40, nil); !errors.Is(err, c.want) {
				t.Fatal("wrong verification result", err)
			}
			if _, err := accepted.Revoked(c.issuer, c.ref, 40); !errors.Is(err, c.want) {
				t.Fatal("wrong lookup result", err)
			}
		})
	}
	for _, c := range []struct {
		name   string
		change func(*StatusBucketClaim)
		want   error
	}{
		{"generation rollback", func(c *StatusBucketClaim) { c.Generation = 5 }, ErrStatusRollback},
		{"same generation change", func(c *StatusBucketClaim) { c.Generation, c.ValidUntilMS = 6, 199 }, ErrStatusRollback},
		{"older publication", func(c *StatusBucketClaim) { c.IssuedAtMS = 9 }, ErrStatusRollback},
		{"resized", func(c *StatusBucketClaim) { c.Size = 11 }, ErrStatusRollback},
		{"unfrozen", func(c *StatusBucketClaim) { c.Frozen = false }, ErrStatusRollback},
		{"short gzip", func(c *StatusBucketClaim) { c.Compressed = gzipBits([]byte{0}) }, ErrStatusBitstring},
		{"oversized gzip output", func(c *StatusBucketClaim) { c.Compressed = gzipBits(make([]byte, 8192)) }, ErrStatusBitstring},
		{"gzip checksum", func(c *StatusBucketClaim) {
			c.Compressed = bytes.Clone(c.Compressed)
			c.Compressed[len(c.Compressed)-8] ^= 1
		}, ErrStatusBitstring},
	} {
		t.Run(c.name, func(t *testing.T) {
			next := base
			next.Generation++
			c.change(&next)
			if _, err := VerifyStatusBucket(sign(next), issuer, ref, keys.Ed25519, 50, &accepted); !errors.Is(err, c.want) {
				t.Fatal("unexpected successor result", err)
			}
		})
	}
}
