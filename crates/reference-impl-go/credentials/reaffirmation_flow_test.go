package credentials

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestReaffirmationFlowLockedCorpus(t *testing.T) {
	const (
		theSite = "did:web:site-a.example"
		now     = 1_700_000_001_000
	)
	siteEd, _, siteKeys := fixtureKeys(t, 0x50)
	memberEd, _, _ := fixtureKeys(t, 0x40)
	load := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/reaffirmation", name+".cbor"))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	memberWire := load("positive/member")
	wantRequest := load("positive/request")
	request, err := BuildReaffirmationRequest(memberWire, theSite, now)
	if err != nil || !bytes.Equal(request, wantRequest) {
		t.Fatalf("request differs from Rust: %v", err)
	}
	parsedRequest, err := DecodeReaffirmationRequest(wantRequest)
	if err != nil || parsedRequest.MemberTimestamp != now || parsedRequest.Digest != memberCredentialDigest(memberWire) {
		t.Fatalf("request binding differs: %v", err)
	}
	wantChallenge := load("positive/challenge")
	audience := repeatedBytes32(0x31)
	otherAudience := audience
	otherAudience[31] ^= 1
	scopedMember, scopedChallenge := load("positive/deployment-member"), load("positive/deployment-challenge")
	scopedEnvelope, err := cose.Decode(scopedMember, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := scopedEnvelope.Verify("member-vc", audience[:], siteKeys.Ed25519[:], siteKeys.MLDSA[:]); err != nil {
		t.Fatal(err)
	}
	scopedProof, err := SignReaffirmationProofForAudience(scopedChallenge, scopedMember, theSite, siteKeys.Ed25519, memberEd, now, audience)
	if err != nil || !bytes.Equal(scopedProof, load("positive/deployment-proof")) {
		t.Fatalf("deployment proof differs from Rust: %v", err)
	}
	if _, err := SignReaffirmationProofForAudience(scopedChallenge, scopedMember, theSite, siteKeys.Ed25519, memberEd, now, otherAudience); err == nil {
		t.Fatal("accepted challenge from another deployment")
	}
	scopedRAC := load("positive/deployment-rac")
	accepted, err := VerifyReaffirmationForAudience(scopedRAC, theSite, siteKeys.Ed25519[:], now+1000, audience)
	if err != nil || accepted.CredentialDigest != memberCredentialDigest(scopedMember) {
		t.Fatalf("deployment RAC refers to different authority: %v", err)
	}
	if _, err := VerifyReaffirmationForAudience(scopedRAC, theSite, siteKeys.Ed25519[:], now+1000, otherAudience); err == nil {
		t.Fatal("accepted RAC from another deployment")
	}
	if _, err := SignReaffirmationProofForAudience(wantChallenge, memberWire, theSite, siteKeys.Ed25519, memberEd, now, audience); err == nil {
		t.Fatal("accepted challenge with an empty binding")
	}
	challenge, err := authenticateReaffirmationChallenge(scopedChallenge, theSite, siteKeys.Ed25519, audience[:])
	if err != nil {
		t.Fatal(err)
	}
	signChallenge := func(c ReaffirmationChallenge) []byte {
		t.Helper()
		payload, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		env, err := cose.Sign(cose.Sign1, payload, "reaffirmation-challenge", audience[:], siteEd, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	if got := signChallenge(challenge); !bytes.Equal(got, scopedChallenge) {
		t.Fatal("Go signed challenge differs from Rust")
	}
	if _, err := SignReaffirmationProofForAudience(scopedChallenge, scopedMember, "did:web:other.example", siteKeys.Ed25519, memberEd, now, audience); !errors.Is(err, ErrReaffirmationSite) {
		t.Fatalf("the client signed for an unexpected Site: %v", err)
	}
	if _, err := SignReaffirmationProofForAudience(scopedChallenge, scopedMember, theSite, siteKeys.Ed25519, siteEd, now, audience); !errors.Is(err, ErrReaffirmationProof) {
		t.Fatalf("the client accepted a mismatched member key: %v", err)
	}
	if _, err := SignReaffirmationProofForAudience(scopedChallenge, scopedMember, theSite, siteKeys.Ed25519, memberEd, challenge.ValidUntil, audience); !errors.Is(err, ErrTime) {
		t.Fatalf("the client accepted an expired challenge: %v", err)
	}
	if _, err := SignReaffirmationProofForAudience(scopedChallenge, scopedMember, theSite, siteKeys.Ed25519, memberEd, now-reaffirmationTimestampToleranceMS-1, audience); !errors.Is(err, ErrTime) {
		t.Fatalf("the client accepted excessive clock skew: %v", err)
	}
	other := challenge
	other.Digest[0] ^= 1
	if _, err := SignReaffirmationProofForAudience(signChallenge(other), scopedMember, theSite, siteKeys.Ed25519, memberEd, now, audience); !errors.Is(err, ErrCredentialReference) {
		t.Fatalf("the client accepted a different signed credential digest: %v", err)
	}
	other = challenge
	other.AuthorityValidUntil++
	if _, err := SignReaffirmationProofForAudience(signChallenge(other), scopedMember, theSite, siteKeys.Ed25519, memberEd, now, audience); !errors.Is(err, ErrTime) {
		t.Fatalf("the client accepted authority past member expiry: %v", err)
	}
	for _, name := range []string{"request-legacy", "request-extra-field"} {
		if _, err := DecodeReaffirmationRequest(load("negative/" + name)); err == nil {
			t.Fatal("accepted invalid request", name)
		}
	}
	for _, name := range []string{"proof-legacy", "proof-extra-field"} {
		if _, err := DecodeReaffirmationProof(load("negative/" + name)); err == nil {
			t.Fatal("accepted invalid proof", name)
		}
	}
	for _, name := range []string{"challenge-legacy", "challenge-extra-field"} {
		if _, err := authenticateReaffirmationChallenge(load("negative/"+name), theSite, siteKeys.Ed25519, nil); err == nil {
			t.Fatal("accepted invalid challenge", name)
		}
	}
	for _, name := range []string{"rac-legacy", "rac-extra-field", "rac-empty-interval", "rac-overlong"} {
		if _, err := verifyUnscopedReaffirmation(load("negative/"+name), theSite, siteKeys.Ed25519[:], now); err == nil {
			t.Fatal("accepted invalid signed RAC", name)
		}
	}
}
