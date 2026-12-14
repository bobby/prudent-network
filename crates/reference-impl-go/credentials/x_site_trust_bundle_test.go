package credentials

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

var regenerateTrustBundle = flag.Bool("regenerate-trust-bundle", false, "write the discovery container witnesses")

const trustBundleVectors = "../../../spec/vectors/x-site-trust-bundle"

func TestXSiteTrustBundleVectors(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		wire, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	tc := read("../../../spec/vectors/credentials/positive/x-site-tc-001.cbor")
	envelope, err := cose.Decode(tc, cose.Hybrid44, maxBundleTCBytes)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := DecodeXSiteClaim(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	empty := XSiteTrustBundle{Issuer: claim.Issuer, PublishedMS: 1_700_000_000_000}
	populated := empty
	populated.TCs = [][]byte{tc}
	emptyBytes, err := empty.Encode()
	if err != nil {
		t.Fatal(err)
	}
	populatedBytes, err := populated.Encode()
	if err != nil {
		t.Fatal(err)
	}
	extra := append([]byte{0xa5}, emptyBytes[1:4]...)
	extra = append(appendText(extra, "x"), 0)
	extra = append(extra, emptyBytes[4:]...)
	noncanonical := append(bytes.Clone(emptyBytes[:3]), 0x18, 0x01)
	noncanonical = append(noncanonical, emptyBytes[4:]...)

	for _, test := range []struct {
		name     string
		wire     []byte
		expected *XSiteTrustBundle
	}{
		{"empty.cbor", emptyBytes, &empty},
		{"issued-link.cbor", populatedBytes, &populated},
		{"negative/extra-field.cbor", extra, nil},
		{"negative/noncanonical-version.cbor", noncanonical, nil},
		{"negative/truncated.cbor", emptyBytes[:len(emptyBytes)-1], nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(trustBundleVectors, test.name)
			if *regenerateTrustBundle {
				if err := os.WriteFile(path, test.wire, 0644); err != nil {
					t.Fatal(err)
				}
			}
			wire := read(path)
			if !bytes.Equal(wire, test.wire) {
				t.Fatal("fixture differs from the Go encoder")
			}
			decoded, err := DecodeXSiteTrustBundle(wire)
			if test.expected == nil {
				if !errors.Is(err, ErrClaim) {
					t.Fatalf("invalid bundle: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if decoded.Issuer != test.expected.Issuer || decoded.PublishedMS != test.expected.PublishedMS ||
				len(decoded.TCs) != len(test.expected.TCs) {
				t.Fatal("decoded bundle differs from the expected values")
			}
			roundTrip, err := decoded.Encode()
			if err != nil || !bytes.Equal(roundTrip, wire) {
				t.Fatalf("bundle did not round-trip: %v", err)
			}
		})
	}
}

func TestXSiteTrustBundleLimits(t *testing.T) {
	bundle := XSiteTrustBundle{Issuer: "did:web:site.example"}
	tooMany := appendHead(appendText(appendHead(nil, 5, 4), "v"), 0, 1)
	tooMany = appendHead(appendText(tooMany, "tcs"), 4, maxTrustBundleTCs+1)
	tooLarge := appendHead(appendText(appendHead(nil, 5, 4), "v"), 0, 1)
	tooLarge = appendHead(appendText(tooLarge, "tcs"), 4, 1)
	tooLarge = appendHead(tooLarge, 2, maxBundleTCBytes+1)
	for _, wire := range [][]byte{tooMany, tooLarge, make([]byte, maxTrustBundleBytes+1)} {
		if _, err := DecodeXSiteTrustBundle(wire); !errors.Is(err, ErrClaim) {
			t.Fatalf("over-cap bundle: %v", err)
		}
	}
	for _, entries := range [][][]byte{make([][]byte, maxTrustBundleTCs+1), {make([]byte, maxBundleTCBytes+1)}} {
		bundle.TCs = entries
		if _, err := bundle.Encode(); !errors.Is(err, ErrClaim) {
			t.Fatalf("over-cap encoding: %v", err)
		}
	}
}
