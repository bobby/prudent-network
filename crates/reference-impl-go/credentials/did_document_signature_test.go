package credentials

import (
	"bytes"
	"crypto/sha256"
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
	const site = "did:web:site-a.example"
	key, _, keys := fixtureKeys(t, 0x57)
	binding, err := didDocumentBinding(site, keys)
	if err != nil {
		t.Fatal(err)
	}
	revision := sha256.Sum256(body)
	encode := func(body []byte, purpose string, binding []byte) []byte {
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
	positive := encode(body, didDocumentPurpose, binding[:])
	for _, fixture := range []struct {
		name string
		wire []byte
	}{
		{"root-ed25519.bin", keys.Ed25519[:]},
		{"did.json.sig", positive},
		{"negative/wrong-purpose.cbor", encode(body, "status-bucket", binding[:])},
		{"negative/bound-elsewhere.cbor", encode(body, didDocumentPurpose, []byte("another context"))},
		{"negative/truncated.cbor", positive[:len(positive)-1]},
		{"negative/empty-binding.cbor", encode(body, didDocumentPurpose, nil)},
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
	document, err := VerifyDIDDiscovery(read("did.json.sig"), body, site, keys, revision)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint, ok := document.ServiceEndpoint("XSiteTrustBundle"); !ok || endpoint != "https://site-a.example/trust.cbor" {
		t.Fatalf("X-Site discovery endpoint = %q, %v", endpoint, ok)
	}
	if _, err := VerifyDIDDiscovery(positive, body, "did:web:site-b.example", keys, revision); err == nil {
		t.Fatalf("signed document for another Site: %v", err)
	}
	for _, bad := range []string{"wrong-purpose", "bound-elsewhere", "truncated", "empty-binding"} {
		t.Run(bad, func(t *testing.T) {
			if _, err := VerifyDIDDiscovery(read("negative/"+bad+".cbor"), body, site, keys, revision); err == nil {
				t.Fatal("verified a malformed or context-mismatched companion")
			}
		})
	}
	alternate := append(bytes.Clone(body), ' ')
	if _, err := VerifyDIDDiscovery(positive, alternate, site, keys, revision); !errors.Is(err, ErrDIDBodyMismatch) {
		t.Fatalf("changed body: %v", err)
	}
	signedAlternate := encode(alternate, didDocumentPurpose, binding[:])
	if _, err := VerifyDIDDiscovery(signedAlternate, alternate, site, keys, revision); !errors.Is(err, ErrDIDRevision) {
		t.Fatalf("unapproved signed revision: %v", err)
	}
	successor := keys
	successor.X25519[31] ^= 1
	if _, err := VerifyDIDDiscovery(positive, body, site, successor, revision); err == nil {
		t.Fatal("verified a previous root's companion with a reused Ed25519 key")
	}
	if _, err := VerifyDIDDiscovery(make([]byte, maxDIDCompanionBytes+1), body, site, keys, revision); !errors.Is(err, ErrDIDCompanionSize) {
		t.Fatalf("over-cap companion: %v", err)
	}
	if _, err := VerifyDIDDiscovery(positive, make([]byte, maxDIDDocumentBytes+1), site, keys, revision); !errors.Is(err, ErrDIDDocument) {
		t.Fatalf("over-cap document: %v", err)
	}
	wrong := []byte(`{"id":"did:web:site-b.example"}`)
	signedWrong := encode(wrong, didDocumentPurpose, binding[:])
	if _, err := VerifyDIDDiscovery(signedWrong, wrong, site, keys, sha256.Sum256(wrong)); !errors.Is(err, ErrIssuer) {
		t.Fatalf("valid signature over a document naming another Site: %v", err)
	}
}
