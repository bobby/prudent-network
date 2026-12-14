package credentials

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDIDDiscoveryVectors(t *testing.T) {
	const corpus = "../../../spec/vectors/did-discovery"
	body, err := os.ReadFile(filepath.Join(corpus, "site-a.json"))
	if err != nil {
		t.Fatal(err)
	}
	document, err := DecodeDIDDocument(body)
	if err != nil || document.ID != "did:web:site-a.example" {
		t.Fatalf("unexpected Site identity %q, %v", document.ID, err)
	}
	for _, test := range []struct{ name, endpoint string }{
		{"BitstringStatusList2025", "https://site-a.example/status/"},
		{"StatusMutationFeed2025", "wss://site-a.example/status/feed"},
		{"XSiteTrustBundle", "https://site-a.example/trust.cbor"},
		{"RekorV2", "https://log.site-a.example"},
		{"DisasterOfficerSet", "https://site-a.example/officers.cbor"},
		{"OID4VCIIssuer", "https://site-a.example/enroll"},
	} {
		if endpoint, ok := document.ServiceEndpoint(test.name); !ok || endpoint != test.endpoint {
			t.Errorf("%s endpoint = %q, %v", test.name, endpoint, ok)
		}
	}
	if _, ok := document.ServiceEndpoint("KeyRotationLog2025"); ok {
		t.Error("returned an absent service")
	}

	negatives, err := filepath.Glob(filepath.Join(corpus, "negative", "*.json"))
	if err != nil || len(negatives) == 0 {
		t.Fatalf("missing negative corpus: %v", err)
	}
	for _, path := range negatives {
		t.Run(filepath.Base(path), func(t *testing.T) {
			wire, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeDIDDocument(wire); !errors.Is(err, ErrDIDDocument) {
				t.Fatalf("malformed document: %v", err)
			}
		})
	}
	padded := append(bytes.Clone(body), bytes.Repeat([]byte(" "), maxDIDDocumentBytes-len(body))...)
	if _, err := DecodeDIDDocument(padded); err != nil {
		t.Fatalf("document at the byte cap: %v", err)
	}
	if _, err := DecodeDIDDocument(append(padded, ' ')); !errors.Is(err, ErrDIDDocument) {
		t.Fatalf("over-cap document: %v", err)
	}
}

func TestDIDDiscoveryExtensionDepth(t *testing.T) {
	for _, boundary := range []struct {
		arrays int
		accept bool
	}{{126, true}, {127, false}} {
		body := fmt.Sprintf(`{"id":"did:web:site-a.example","extension":%snull%s}`,
			strings.Repeat("[", boundary.arrays), strings.Repeat("]", boundary.arrays))
		if _, err := DecodeDIDDocument([]byte(body)); (err == nil) != boundary.accept {
			t.Fatalf("extension with %d nested arrays: %v", boundary.arrays, err)
		}
	}
}
