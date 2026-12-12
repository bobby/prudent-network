package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const federationFixtureTime uint64 = 1_700_000_000_000

func requireCredentialCount(t *testing.T, lane, pattern string, want int) {
	t.Helper()
	fixtures, err := filepath.Glob(filepath.Join(credentialCorpus, lane, pattern))
	if err != nil || len(fixtures) != want {
		t.Fatalf("%s %s: found %d fixtures, want %d (%v)", lane, pattern, len(fixtures), want, err)
	}
}

func requireCredentialBytes(t *testing.T, wire, payload []byte, purpose string, ed ed25519.PrivateKey, ml *mldsa.PrivateKey) {
	t.Helper()
	env, err := cose.Sign(cose.Hybrid44, payload, purpose, nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	got, err := env.Encode()
	if err != nil || !bytes.Equal(wire, got) {
		t.Fatalf("independently encoded and signed credential differs from Rust fixture: %v", err)
	}
}

func TestXSiteCredentialCorpus(t *testing.T) {
	requireCredentialCount(t, "positive", "x-site-tc-*.cbor", 10)
	for i := range 10 {
		file := fmt.Sprintf("x-site-tc-%03d.cbor", i+1)
		t.Run(file, func(t *testing.T) {
			wire := readCredentialFixture(t, "positive", file)
			issuer := fmt.Sprintf("did:web:site-%c.example", 'a'+i%3)
			ed, ml, keys := fixtureKeys(t, 0x50+byte(i%3))
			now := federationFixtureTime + uint64(i)*86_400_000
			claim, err := VerifyXSite(wire, issuer, keys.Ed25519[:], keys.MLDSA[:], now)
			if err != nil {
				t.Fatal(err)
			}
			_, _, subjectKeys := fixtureKeys(t, 0x60+byte(i))
			if claim.SubjectKeys != subjectKeys || claim.Subject != fmt.Sprintf("did:web:peer-%03d.example", i+1) {
				t.Fatal("cross-site claim names a different subject or root key set")
			}
			if claim.ValidFrom != now || claim.Status.Bucket != 0 || claim.Status.Index != uint32(i) {
				t.Fatalf("unexpected time or status reference: %d %+v", claim.ValidFrom, claim.Status)
			}
			payload, err := claim.Encode()
			if err != nil {
				t.Fatal(err)
			}
			requireCredentialBytes(t, wire, payload, "x-site-trust", ed, ml)
			if err := claim.CheckScopeCeiling(claim.Capabilities); err != nil {
				t.Fatal(err)
			}
			for _, rejected := range []uint64{claim.ValidFrom - 1, claim.ValidUntil} {
				if _, err := VerifyXSite(wire, issuer, keys.Ed25519[:], keys.MLDSA[:], rejected); !errors.Is(err, ErrTime) {
					t.Fatalf("clock boundary %d: %v", rejected, err)
				}
			}
		})
	}
}

func TestXSiteCredentialRejectsLockedNegatives(t *testing.T) {
	requireCredentialCount(t, "negative", "*xsite-*.cbor", 3)
	const issuer = "did:web:site-a.example"
	_, _, normalKeys := fixtureKeys(t, 0x50)
	_, _, negativeKeys := fixtureKeys(t, 0x70)

	stripped := readCredentialFixture(t, "negative", "stripping-cose-sign1-xsite-001.cbor")
	if _, err := VerifyXSite(stripped, issuer, negativeKeys.Ed25519[:], negativeKeys.MLDSA[:], federationFixtureTime); err == nil {
		t.Fatal("accepted a cross-site credential with one signature")
	}

	missing := readCredentialFixture(t, "negative", "missing-bucket-xsite-001.cbor")
	if _, err := VerifyXSite(missing, issuer, normalKeys.Ed25519[:], normalKeys.MLDSA[:], federationFixtureTime); !errors.Is(err, ErrClaim) {
		t.Fatalf("missing bucket: %v", err)
	}

	overreach := readCredentialFixture(t, "negative", "chain-break-xsite-001.cbor")
	claim, err := VerifyXSite(overreach, issuer, negativeKeys.Ed25519[:], negativeKeys.MLDSA[:], federationFixtureTime)
	if err != nil {
		t.Fatalf("the overreach fixture must have valid signatures: %v", err)
	}
	if err := claim.CheckScopeCeiling([]string{"mesh.peer"}); !errors.Is(err, ErrScope) {
		t.Fatalf("accepted an overbroad delegation: %v", err)
	}
}

func TestFederationGroupCredentialCorpus(t *testing.T) {
	requireCredentialCount(t, "positive", "federation-group-*.cbor", 5)
	const admin = "did:web:admin-a.example"
	ed, ml, keys := fixtureKeys(t, 0x50)
	members := [][]string{
		{"did:web:m1.example", "did:web:m2.example", "did:web:m3.example"},
		{"did:web:m4.example", "did:web:m5.example"},
		{"did:web:m6.example", "did:web:m7.example", "did:web:m8.example", "did:web:m9.example", "did:web:m10.example"},
		{"did:web:solo.example"},
		{"did:web:m11.example", "did:web:m12.example", "did:web:m13.example"},
	}
	for i, expected := range members {
		file := fmt.Sprintf("federation-group-%03d.cbor", i+1)
		t.Run(file, func(t *testing.T) {
			wire := readCredentialFixture(t, "positive", file)
			env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := DecodeFederationGroupClaim(env.Payload)
			if err != nil {
				t.Fatal(err)
			}
			claim, err := VerifyFederationGroup(wire, admin, keys.Ed25519[:], keys.MLDSA[:], decoded.ValidFrom)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(claim.MemberSites, expected) || claim.Status.Bucket != 0 || claim.Status.Index != uint32(i) {
				t.Fatalf("unexpected membership or status reference: %v %+v", claim.MemberSites, claim.Status)
			}
			payload, err := claim.Encode()
			if err != nil {
				t.Fatal(err)
			}
			requireCredentialBytes(t, wire, payload, "federation-group", ed, ml)
			if _, err := VerifyFederationGroup(wire, admin, keys.Ed25519[:], keys.MLDSA[:], claim.ValidUntil); !errors.Is(err, ErrTime) {
				t.Fatalf("group accepted at expiry: %v", err)
			}
		})
	}
}

func TestFederationGroupRejectsLockedNegatives(t *testing.T) {
	requireCredentialCount(t, "negative", "*fg-*.cbor", 3)
	const admin = "did:web:admin-a.example"
	_, _, normalKeys := fixtureKeys(t, 0x50)
	_, _, negativeKeys := fixtureKeys(t, 0x70)
	for _, test := range []struct {
		file string
		keys *KeySet
		want error
	}{
		{"expired-temporal-fg-001.cbor", &negativeKeys, ErrTime},
		{"missing-bucket-fg-001.cbor", &normalKeys, ErrClaim},
		{"missing-status-ref-fg-001.cbor", &normalKeys, ErrClaim},
	} {
		t.Run(test.file, func(t *testing.T) {
			wire := readCredentialFixture(t, "negative", test.file)
			_, err := VerifyFederationGroup(wire, admin, test.keys.Ed25519[:], test.keys.MLDSA[:], federationFixtureTime)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestFederationClaimInvariants(t *testing.T) {
	xsite := readCredentialFixture(t, "positive", "x-site-tc-001.cbor")
	link, err := cose.Decode(xsite, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	selfIssued := bytes.Replace(link.Payload, appendText(nil, "did:web:peer-001.example"), appendText(nil, "did:web:site-a.example"), 1)
	if _, err := DecodeXSiteClaim(selfIssued); !errors.Is(err, ErrSelfIssued) {
		t.Fatalf("accepted a self-issued cross-site credential: %v", err)
	}

	group := readCredentialFixture(t, "positive", "federation-group-001.cbor")
	env, err := cose.Decode(group, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.Replace(env.Payload, appendText(nil, "did:web:m2.example"), appendText(nil, "did:web:m1.example"), 1)
	memberArray := appendHead(appendText(nil, "member_sites"), 4, 3)
	for name, invalid := range map[string][]byte{
		"duplicate member": duplicate,
		"too many members": bytes.Replace(env.Payload, memberArray, appendHead(appendText(nil, "member_sites"), 4, 65), 1),
	} {
		if bytes.Equal(env.Payload, invalid) {
			t.Fatalf("%s did not modify payload", name)
		}
		if _, err := DecodeFederationGroupClaim(invalid); !errors.Is(err, ErrClaim) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
}
