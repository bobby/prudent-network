package credentials

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"golang.org/x/crypto/chacha20"
)

const credentialCorpus = "../../../spec/vectors/credentials"

// These seed bytes identify public deterministic test vectors only.
func fixtureKeys(t *testing.T, seed byte) (ed25519.PrivateKey, *mldsa.PrivateKey, KeySet) {
	t.Helper()
	return fixtureKeysFromSeed(t, bytes.Repeat([]byte{seed}, 32))
}

func fixtureKeysFromSeed(t *testing.T, seed []byte) (ed25519.PrivateKey, *mldsa.PrivateKey, KeySet) {
	t.Helper()
	cipher, err := chacha20.NewUnauthenticatedCipher(seed, make([]byte, 12))
	if err != nil {
		t.Fatal(err)
	}
	var material [160]byte
	cipher.XORKeyStream(material[:], material[:])
	ed := ed25519.NewKeyFromSeed(material[:32])
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), material[32:64])
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.X25519().NewPrivateKey(material[64:96])
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(material[96:])
	if err != nil {
		t.Fatal(err)
	}
	return ed, ml, KeySet{
		Ed25519: [32]byte(ed.Public().(ed25519.PublicKey)),
		MLDSA:   [1312]byte(ml.PublicKey().Bytes()),
		X25519:  [32]byte(x.PublicKey().Bytes()),
		MLKEM:   [1184]byte(kem.EncapsulationKey().Bytes()),
	}
}

func readCredentialFixture(t *testing.T, lane, file string) []byte {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join(credentialCorpus, lane, file))
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestMemberCredentialCorpus(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(credentialCorpus, "positive", "member-vc-*.cbor"))
	if err != nil || len(files) != 10 {
		t.Fatalf("member corpus: got %d files, %v", len(files), err)
	}
	issuers := []byte{0x50, 0x50, 0x51, 0x51, 0x52, 0x50, 0x50, 0x51, 0x52, 0x52}
	buckets := []uint32{0, 1, 0, 0, 0, 15, 0, 0, 2, 0}
	indices := []uint32{42, 7, 0, 12345, 99, 131071, 88, 15, 4096, 500}
	for i, file := range files {
		name := fmt.Sprintf("member-vc-%03d.cbor", i+1)
		t.Run(name, func(t *testing.T) {
			if filepath.Base(file) != name {
				t.Fatalf("unexpected member fixture %q", file)
			}
			wire := readCredentialFixture(t, "positive", name)
			env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := DecodeMemberClaim(env.Payload)
			if err != nil {
				t.Fatal(err)
			}
			seed := issuers[i]
			issuer := fmt.Sprintf("did:web:site-%c.example", 'a'+seed-0x50)
			ed, ml, root := fixtureKeys(t, seed)
			claim, err := VerifyMember(wire, issuer, root.Ed25519[:], root.MLDSA[:], parsed.ValidFrom)
			if err != nil {
				t.Fatal(err)
			}
			if claim.Status.Bucket != buckets[i] || claim.Status.Index != indices[i] {
				t.Fatalf("member status reference has wrong bucket or slot: %+v", claim.Status)
			}
			_, _, subject := fixtureKeys(t, 0x40+byte(i))
			if claim.Keys != subject || claim.Thumbprint != subject.Thumbprint() {
				t.Fatal("Go and Rust disagree on the derived subject identity")
			}
			payload, err := claim.Encode()
			if err != nil || !bytes.Equal(payload, env.Payload) {
				t.Fatalf("Go member payload differs from Rust fixture: %v", err)
			}
			signed, err := cose.Sign(cose.Hybrid44, payload, "member-vc", nil, ed, ml)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := signed.Encode()
			if err != nil || !bytes.Equal(encoded, wire) {
				t.Fatalf("Go-signed member envelope differs from Rust fixture: %v", err)
			}

			if _, err := VerifyMember(wire, issuer, root.Ed25519[:], root.MLDSA[:], claim.ValidUntil-1); err != nil {
				t.Fatalf("the last millisecond inside the signed window should validate: %v", err)
			}
			for _, now := range []uint64{claim.ValidFrom - 1, claim.ValidUntil} {
				if _, err := VerifyMember(wire, issuer, root.Ed25519[:], root.MLDSA[:], now); !errors.Is(err, ErrTime) {
					t.Fatalf("invalid clock boundary %d: %v", now, err)
				}
			}
		})
	}
}

func TestMemberCredentialRejectsLockedNegatives(t *testing.T) {
	_, _, primary := fixtureKeys(t, 0x50)
	_, _, negative := fixtureKeys(t, 0x70)
	tests := []struct {
		name string
		keys KeySet
		want error
	}{
		{"stripping-cose-sign1-member-001.cbor", negative, nil},
		{"expired-temporal-member-001.cbor", negative, ErrTime},
		{"thumbprint-mismatch-member-001.cbor", negative, ErrThumbprint},
		{"missing-bucket-member-001.cbor", primary, ErrClaim},
	}
	files, err := filepath.Glob(filepath.Join(credentialCorpus, "negative", "*member-*.cbor"))
	if err != nil || len(files) != len(tests) {
		t.Fatalf("member negative corpus: got %d files, %v", len(files), err)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wire := readCredentialFixture(t, "negative", test.name)
			_, err := VerifyMember(wire, "did:web:site-a.example", test.keys.Ed25519[:], test.keys.MLDSA[:], 1_700_000_000_000)
			if err == nil || test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("got %v, want rejection %v", err, test.want)
			}
		})
	}
}

func TestMemberCredentialRejectsWrongTrustAndPurpose(t *testing.T) {
	wire := readCredentialFixture(t, "positive", "member-vc-001.cbor")
	ed, ml, issuer := fixtureKeys(t, 0x50)
	_, _, other := fixtureKeys(t, 0x51)
	const now = 1_700_000_000_000
	const did = "did:web:site-a.example"
	if _, err := VerifyMember(wire, "did:web:site-b.example", issuer.Ed25519[:], issuer.MLDSA[:], now); !errors.Is(err, ErrIssuer) {
		t.Fatalf("wrong issuer: %v", err)
	}
	for _, keys := range []struct{ ed, ml []byte }{
		{other.Ed25519[:], issuer.MLDSA[:]},
		{issuer.Ed25519[:], other.MLDSA[:]},
	} {
		if _, err := VerifyMember(wire, did, keys.ed, keys.ml, now); err == nil {
			t.Fatal("accepted a member credential with only one correct issuer key")
		}
	}
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	wrongPurpose, err := cose.Sign(cose.Hybrid44, env.Payload, "x-site-trust", nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = wrongPurpose.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMember(wire, did, issuer.Ed25519[:], issuer.MLDSA[:], now); err == nil {
		t.Fatal("accepted another signing purpose")
	}
}

func TestMemberClaimRejectsOutsideDeterministicProfile(t *testing.T) {
	wire := readCredentialFixture(t, "positive", "member-vc-001.cbor")
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := DecodeMemberClaim(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	claim.Status.URL = "https://example.org/café"
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeMemberClaim(payload); err != nil {
		t.Fatalf("normal Unicode text should round-trip: %v", err)
	}
	decomposed := appendText(nil, "https://example.org/cafe\u0301")
	oldURL := appendText(nil, claim.Status.URL)
	scopeKey := appendText(nil, "capabilities")
	replaceScopes := append(append([]byte(nil), scopeKey...), 0x98, 65)
	for name, mutated := range map[string][]byte{
		"trailing data":     append(bytes.Clone(payload), 0),
		"nonminimal count":  append([]byte{0xb8, 9}, payload[1:]...),
		"decomposed text":   bytes.Replace(payload, oldURL, decomposed, 1),
		"scope count":       bytes.Replace(payload, append(append([]byte(nil), scopeKey...), 0x81), replaceScopes, 1),
		"oversized URL":     bytes.Replace(payload, oldURL, appendText(nil, strings.Repeat("x", maxURLBytes+1)), 1),
		"unknown field key": bytes.Replace(payload, appendText(nil, "issuer"), appendText(nil, "unused"), 1),
	} {
		if bytes.Equal(payload, mutated) {
			t.Fatalf("%s did not modify the claim", name)
		}
		if _, err := DecodeMemberClaim(mutated); !errors.Is(err, ErrClaim) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
}
