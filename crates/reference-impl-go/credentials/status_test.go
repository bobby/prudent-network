package credentials

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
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
			// Encode the status-bucket CDDL map in encoded-key order.
			payload := appendHead(nil, 5, 10)
			payload = appendHead(appendText(payload, "v"), 0, 1)
			payload = appendHead(appendText(payload, "size"), 0, 8)
			payload = appendHead(appendText(payload, "bucket"), 0, 7)
			payload = append(appendText(payload, "frozen"), 0xf4)
			payload = appendBytes(appendText(payload, "bitstring"), bitstring)
			payload = appendHead(appendText(payload, "issued_at"), 0, fixture.issuedAt)
			payload = appendText(appendText(payload, "bucket_url"), "https://site-a.example/opaque-status")
			payload = appendHead(appendText(payload, "generation"), 0, fixture.generation)
			payload = appendText(appendText(payload, "issuer_did"), "did:web:site-a.example")
			payload = appendHead(appendText(payload, "valid_until"), 0, fixture.issuedAt+validity)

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
