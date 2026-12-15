package credentials

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const tokenIssuer = "did:web:site-a.example"

// The retained historical fixtures pin parser behavior without selecting
// the production deployment redemption path.
func verifyHistoricalOfflineOffer(wire []byte, issuer string, edPublic []byte, now uint64) (*OfflineOfferClaim, error) {
	return verifyOfflineOffer(wire, issuer, edPublic, now, nil)
}

func TestCapabilityDeltaCorpus(t *testing.T) {
	requireCredentialCount(t, "positive", "capability-delta-*.cbor", 5)
	requireCredentialCount(t, "negative", "*delta-*.cbor", 2)
	ed, ml, keys := fixtureKeys(t, 0x50)
	member := [16]byte(bytes.Repeat([]byte{0xab}, 16))
	for i := range 5 {
		file := fmt.Sprintf("capability-delta-%03d.cbor", i+1)
		t.Run(file, func(t *testing.T) {
			wire := readCredentialFixture(t, "positive", file)
			now := federationFixtureTime + uint64(i)*86_400_000
			claim, err := VerifyCapabilityDelta(wire, tokenIssuer, keys.Ed25519[:], keys.MLDSA[:], member, now)
			if err != nil {
				t.Fatal(err)
			}
			if claim.Status.Bucket != 0 || claim.Status.Index != uint32(i) {
				t.Fatalf("unexpected status reference: %+v", claim.Status)
			}
			payload, err := claim.Encode()
			if err != nil {
				t.Fatal(err)
			}
			requireCredentialBytes(t, wire, payload, "capability-delta", ed, ml)
			if _, err := VerifyCapabilityDelta(wire, tokenIssuer, keys.Ed25519[:], keys.MLDSA[:], [16]byte{}, now); !errors.Is(err, ErrCredentialReference) {
				t.Fatalf("delta for another member: %v", err)
			}
		})
	}
	for _, file := range []string{"missing-bucket-delta-001.cbor", "missing-status-ref-delta-001.cbor"} {
		wire := readCredentialFixture(t, "negative", file)
		if _, err := VerifyCapabilityDelta(wire, tokenIssuer, keys.Ed25519[:], keys.MLDSA[:], member, federationFixtureTime); !errors.Is(err, ErrClaim) {
			t.Fatalf("%s: %v", file, err)
		}
	}
}

func TestSignedTokenCorpus(t *testing.T) {
	requireCredentialCount(t, "positive", "rac-*.cbor", 5)
	requireCredentialCount(t, "positive", "offline-offer-*.cbor", 5)
	ed, _, keys := fixtureKeys(t, 0x50)
	embedded := readCredentialFixture(t, "positive", "member-vc-001.cbor")
	for i := range 5 {
		now := federationFixtureTime + uint64(i)*3_600_000
		racFile := fmt.Sprintf("rac-%03d.cbor", i+1)
		t.Run(racFile, func(t *testing.T) {
			wire := readCredentialFixture(t, "positive", racFile)
			rac, err := verifyUnscopedReaffirmation(wire, tokenIssuer, keys.Ed25519[:], now)
			if err != nil {
				t.Fatal(err)
			}
			memberWire := readCredentialFixture(t, "positive", fmt.Sprintf("member-vc-%03d.cbor", i+1))
			// These shape fixtures carry a synthetic VC ID. Test the real
			// joined ID and digest using the reaffirmation flow fixture below.
			if err := rac.CheckMemberBinding(rac.MemberID, memberWire); err != nil {
				t.Fatal(err)
			}
			payload, err := rac.Encode()
			if err != nil {
				t.Fatal(err)
			}
			requireTokenBytes(t, wire, payload, "reaffirmation", ed)
			if _, err := verifyUnscopedReaffirmation(wire, tokenIssuer, keys.Ed25519[:], rac.ValidUntil); !errors.Is(err, ErrTime) {
				t.Fatalf("RAC at expiry: %v", err)
			}
		})
		offerFile := fmt.Sprintf("offline-offer-%03d.cbor", i+1)
		t.Run(offerFile, func(t *testing.T) {
			wire := readCredentialFixture(t, "positive", offerFile)
			offer, err := verifyHistoricalOfflineOffer(wire, tokenIssuer, keys.Ed25519[:], now)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(offer.Credential, embedded) {
				t.Fatal("the signed offer contains different member bytes")
			}
			payload, err := offer.Encode()
			if err != nil {
				t.Fatal(err)
			}
			requireTokenBytes(t, wire, payload, "offline-offer", ed)
			if _, err := verifyHistoricalOfflineOffer(wire, tokenIssuer, keys.Ed25519[:], offer.ExpiresAt); err != nil {
				t.Fatalf("offer expires after its signed timestamp: %v", err)
			}
			if _, err := verifyHistoricalOfflineOffer(wire, tokenIssuer, keys.Ed25519[:], offer.ExpiresAt+1); !errors.Is(err, ErrTime) {
				t.Fatalf("expired offer: %v", err)
			}
		})
	}
}

func requireTokenBytes(t *testing.T, wire, payload []byte, purpose string, ed ed25519.PrivateKey) {
	t.Helper()
	env, err := cose.Sign(cose.Sign1, payload, purpose, nil, ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := env.Encode()
	if err != nil || !bytes.Equal(wire, got) {
		t.Fatalf("independent signed token bytes differ from Rust fixture: %v", err)
	}
}

func TestReaffirmationBindsAuthenticatedMember(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("../../../spec/vectors/reaffirmation", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	pins := make(map[string][]byte)
	for row := range strings.SplitSeq(strings.TrimSpace(string(read("synthetic-witness.tsv"))), "\n") {
		name, encoded, ok := strings.Cut(row, "\t")
		key, err := hex.DecodeString(encoded)
		if !ok || err != nil {
			t.Fatal("invalid reaffirmation fixture metadata")
		}
		pins[name] = key
	}
	memberWire := read("positive/member.cbor")
	memberEnvelope, err := cose.Decode(memberWire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	member, err := DecodeMemberClaim(memberEnvelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	member, err = VerifyMember(memberWire, member.Issuer, pins["site_ed25519"], pins["site_mldsa44"], member.ValidFrom)
	if err != nil {
		t.Fatal(err)
	}
	racWire := read("positive/rac.cbor")
	racEnvelope, err := cose.Decode(racWire, cose.Sign1, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	rac, err := DecodeReaffirmationClaim(racEnvelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	rac, err = verifyUnscopedReaffirmation(racWire, rac.Issuer, pins["site_ed25519"], rac.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := rac.CheckMemberBinding(member.ID, memberWire); err != nil {
		t.Fatal(err)
	}
	for _, mismatch := range [][]byte{append(bytes.Clone(memberWire), 0), readCredentialFixture(t, "positive", "member-vc-002.cbor")} {
		if err := rac.CheckMemberBinding(member.ID, mismatch); !errors.Is(err, ErrCredentialReference) {
			t.Fatalf("wrong signed member envelope: %v", err)
		}
	}
	wrongID := member.ID
	wrongID[0] ^= 1
	if err := rac.CheckMemberBinding(wrongID, memberWire); !errors.Is(err, ErrCredentialReference) {
		t.Fatalf("wrong signed member ID: %v", err)
	}
	for _, name := range []string{"rac-legacy", "rac-extra-field", "rac-overlong", "rac-empty-interval"} {
		wire := read("negative/" + name + ".cbor")
		env, err := cose.Decode(wire, cose.Sign1, maxClaimBytes)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.Verify("reaffirmation", nil, pins["site_ed25519"], nil); err != nil {
			t.Fatalf("%s must have a valid signature: %v", name, err)
		}
		if _, err := DecodeReaffirmationClaim(env.Payload); !errors.Is(err, ErrClaim) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestOfferRejectsUndeclaredField(t *testing.T) {
	wire := readCredentialFixture(t, "positive", "offline-offer-001.cbor")
	env, err := cose.Decode(wire, cose.Sign1, maxOfferEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	// delivery_proof sorts after the declared keys in the canonical map.
	payload := append([]byte{0xa7}, env.Payload[1:]...)
	payload = append(appendText(payload, "delivery_proof"), 0xf5)
	ed, _, keys := fixtureKeys(t, 0x50)
	signed, err := cose.Sign(cose.Sign1, payload, "offline-offer", nil, ed, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err = signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyHistoricalOfflineOffer(wire, tokenIssuer, keys.Ed25519[:], federationFixtureTime); !errors.Is(err, ErrClaim) {
		t.Fatalf("signed undeclared field: %v", err)
	}
}

func verifyUnscopedReaffirmation(wire []byte, issuer string, edPublic []byte, now uint64) (*ReaffirmationClaim, error) {
	return verifyReaffirmation(wire, issuer, edPublic, now, nil)
}
