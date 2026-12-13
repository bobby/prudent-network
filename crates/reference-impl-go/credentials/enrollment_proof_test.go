package credentials

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestIndependentEnrollmentProof(t *testing.T) {
	const nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	const issuer = "did:web:site.example"
	fixture := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/oid4vci-proof", name+".cbor"))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	for name, challenge := range map[string]string{"challenge": nonce, "utf8-byte-boundary": strings.Repeat("é", 2048)} {
		t.Run(name, func(t *testing.T) {
			wire := fixture(name)
			if err := VerifyEnrollmentProof(wire, challenge, issuer, public); err != nil {
				t.Fatal(err)
			}
			payload, err := enrollmentProofPayload(challenge, issuer)
			if err != nil {
				t.Fatal(err)
			}
			envelope, err := cose.Sign(cose.Sign1, payload, enrollmentProofPurpose, nil, key, nil)
			if err != nil {
				t.Fatal(err)
			}
			generated, err := envelope.Encode()
			if err != nil || !bytes.Equal(generated, wire) {
				t.Fatalf("Go encoder disagrees with OpenSSL fixture: %v", err)
			}
		})
	}
	for _, name := range []string{"wrong-purpose", "wrong-tag", "trailing-field", "noncanonical-array"} {
		if err := VerifyEnrollmentProof(fixture(name), nonce, issuer, public); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	valid := fixture("challenge")
	for _, check := range []struct{ nonce, issuer string }{
		{"other-nonce", issuer}, {nonce, "did:web:other.example"}, {strings.Repeat("é", 2048) + "a", issuer},
	} {
		if err := VerifyEnrollmentProof(valid, check.nonce, check.issuer, public); err == nil {
			t.Fatal("accepted a substituted issuer, nonce, or oversize challenge")
		}
	}
	wrongKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if err := VerifyEnrollmentProof(valid, nonce, issuer, wrongKey); err == nil {
		t.Fatal("accepted proof under a different device key")
	}
}
