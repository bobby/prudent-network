package credentials

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

var regenerateDIDCompanion = flag.Bool("regenerate-did-companion", false, "write the DID document signature witnesses")

const didCompanionVectors = "../../../spec/vectors/did-document-signature"

func TestDIDDocumentSignatureVectors(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(didCompanionVectors, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	body := read("did.json")
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x57}, ed25519.SeedSize))
	pin := [32]byte(key.Public().(ed25519.PublicKey))
	encode := func(purpose string, binding []byte) []byte {
		t.Helper()
		env, err := cose.Sign(cose.Sign1, body, purpose, binding, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	positive := encode(didDocumentPurpose, nil)
	for _, fixture := range []struct {
		name string
		wire []byte
	}{
		{"root-ed25519.bin", pin[:]},
		{"did.json.sig", positive},
		{"negative/wrong-purpose.cbor", encode("status-bucket", nil)},
		{"negative/bound-elsewhere.cbor", encode(didDocumentPurpose, []byte("another context"))},
		{"negative/truncated.cbor", positive[:len(positive)-1]},
	} {
		if *regenerateDIDCompanion {
			if err := os.WriteFile(filepath.Join(didCompanionVectors, fixture.name), fixture.wire, 0644); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(read(fixture.name), fixture.wire) {
			t.Fatalf("%s differs from the independent Go producer", fixture.name)
		}
	}
	document, err := VerifyDIDDiscovery(read("did.json.sig"), body, "did:web:site-a.example", pin)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint, ok := document.ServiceEndpoint("XSiteTrustBundle"); !ok || endpoint != "https://site-a.example/trust.cbor" {
		t.Fatalf("X-Site discovery endpoint = %q, %v", endpoint, ok)
	}
	if _, err := VerifyDIDDiscovery(positive, body, "did:web:site-b.example", pin); !errors.Is(err, ErrIssuer) {
		t.Fatalf("signed document for another Site: %v", err)
	}
	for _, bad := range []string{"wrong-purpose", "bound-elsewhere", "truncated"} {
		t.Run(bad, func(t *testing.T) {
			if err := VerifyDIDDocumentSignature(read("negative/"+bad+".cbor"), body, pin); err == nil {
				t.Fatal("verified a malformed or context-mismatched companion")
			}
		})
	}
	if err := VerifyDIDDocumentSignature(positive, append(bytes.Clone(body), ' '), pin); !errors.Is(err, ErrDIDBodyMismatch) {
		t.Fatalf("changed body: %v", err)
	}
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x58}, ed25519.SeedSize))
	otherPin := [32]byte(otherKey.Public().(ed25519.PublicKey))
	if err := VerifyDIDDocumentSignature(positive, body, otherPin); err == nil {
		t.Fatal("verified with a different Site pin")
	}
	if err := VerifyDIDDocumentSignature(make([]byte, maxDIDCompanionBytes+1), body, pin); !errors.Is(err, ErrDIDCompanionSize) {
		t.Fatalf("over-cap companion: %v", err)
	}
}
