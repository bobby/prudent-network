package credentials

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var regenerateSiteRootPin = flag.Bool("regenerate-site-root-pin", false, "write the Site root pin vectors")

const siteRootPinVectors = "../../../spec/vectors/site-root-pin"

func TestSiteRootPinVectors(t *testing.T) {
	_, _, keys := fixtureKeys(t, 0xA7)
	pin := SiteRootPin{SiteDID: "did:web:site-a.example.com", Keys: keys}
	positive, err := pin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	unsupported := bytes.Clone(positive)
	unsupported[3] = 2
	noncanonical := append(bytes.Clone(positive[:3]), 0x18, 0x01)
	noncanonical = append(noncanonical, positive[4:]...)
	extra := append([]byte{0xa7}, positive[1:4]...)
	extra = append(appendText(extra, "x"), 0)
	extra = append(extra, positive[4:]...)
	badDID := bytes.Replace(positive, []byte("did:web:"), []byte("http://x"), 1)
	keyField := appendBytes(appendText(nil, "ed25519"), keys.Ed25519[:])
	shortKeyField := appendBytes(appendText(nil, "ed25519"), keys.Ed25519[:31])
	shortKey := bytes.Replace(positive, keyField, shortKeyField, 1)

	for _, fixture := range []struct {
		name string
		wire []byte
		good bool
	}{
		{"site-a.cbor", positive, true},
		{"negative/unsupported-version.cbor", unsupported, false},
		{"negative/noncanonical-version.cbor", noncanonical, false},
		{"negative/extra-field.cbor", extra, false},
		{"negative/invalid-did.cbor", badDID, false},
		{"negative/short-ed25519.cbor", shortKey, false},
		{"negative/truncated.cbor", positive[:len(positive)-1], false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			path := filepath.Join(siteRootPinVectors, fixture.name)
			if *regenerateSiteRootPin {
				if err := os.WriteFile(path, fixture.wire, 0644); err != nil {
					t.Fatal(err)
				}
			}
			wire, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(wire, fixture.wire) {
				t.Fatal("fixture differs from the independent Go producer")
			}
			decoded, err := DecodeSiteRootPin(wire)
			if !fixture.good {
				if !errors.Is(err, ErrClaim) {
					t.Fatalf("invalid root pin: %v", err)
				}
				return
			}
			if err != nil || decoded != pin {
				t.Fatalf("root pin did not round-trip: %v", err)
			}
		})
	}
}

func TestSiteRootPinBounds(t *testing.T) {
	if _, err := DecodeSiteRootPin(make([]byte, maxSiteRootPinBytes+1)); !errors.Is(err, ErrClaim) {
		t.Fatalf("over-cap input: %v", err)
	}
	prefix := "did:web:"
	overlong := prefix + strings.Repeat("a", maxDIDBytes+1-len(prefix))
	pin := SiteRootPin{SiteDID: overlong}
	if _, err := pin.Encode(); !errors.Is(err, ErrClaim) {
		t.Fatalf("over-cap DID: %v", err)
	}
	pin.SiteDID = overlong[:maxDIDBytes]
	wire, err := pin.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := DecodeSiteRootPin(wire); err != nil || decoded != pin {
		t.Fatalf("maximum-length DID did not round-trip: %v", err)
	}
	didField := appendText(nil, pin.SiteDID)
	wire = append(wire[:len(wire)-len(didField)], appendText(nil, overlong)...)
	if _, err := DecodeSiteRootPin(wire); !errors.Is(err, ErrClaim) {
		t.Fatalf("over-cap DID on wire: %v", err)
	}
}
