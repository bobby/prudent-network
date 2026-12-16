package credentials

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	issuerTestTime        = 1_700_000_001_000
	reaffirmationTestSite = "did:web:site-a.example"
)

type reaffirmationFixture struct {
	memberWire         []byte
	siteKey, memberKey ed25519.PrivateKey
	sitePublic         [32]byte
	verify             ReaffirmationMembershipVerifier
	statusDeadline     uint64
}

func newReaffirmationFixture(t *testing.T, statusDeadline uint64) reaffirmationFixture {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/reaffirmation/positive", "deployment-member.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	member, err := decodeReaffirmingMember(wire)
	if err != nil {
		t.Fatal(err)
	}
	siteEd, _, siteKeys := fixtureKeys(t, 0x50)
	memberEd, _, _ := fixtureKeys(t, 0x40)
	artifact := loggedFixtureBytes(loggedEnvelope{wire: wire, size: 1})
	audience := repeatedBytes32(0x31)
	logged, pin, receipt, _, _ := signedLoggedTestCorpusBinding(t, issuerTestTime, []loggedTestArtifact{{artifact, "member-vc", siteKeys}}, audience[:])
	presentation, err := (Presentation{Member: loggedFixtureBytes(logged[0])}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(make([]byte, member.Status.Index/8+1)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	status := StatusBucketClaim{Issuer: member.Issuer, URL: member.Status.URL, Bucket: member.Status.Bucket,
		Size: member.Status.Index + 1, IssuedAtMS: issuerTestTime, ValidUntilMS: statusDeadline,
		Compressed: compressed.Bytes()}
	payload, err := status.Encode()
	if err != nil {
		t.Fatal(err)
	}
	env, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, siteEd, nil)
	if err != nil {
		t.Fatal(err)
	}
	statusWire, err := env.Encode()
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewMembershipVerifier(map[string]KeySet{member.Issuer: siteKeys}, pin)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err = verifier.WithAdmissionAudience(audience)
	if err != nil {
		t.Fatal(err)
	}
	sources := NewMembershipSources(
		func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
			if ref != receipt.Reference() {
				return transparency.CheckpointReceipt{}, ErrCredentialReceipt
			}
			return receipt, nil
		},
		func(issuer string, ref StatusReference, nowMS uint64) (StatusObservation, error) {
			return VerifyStatusBucket(statusWire, issuer, ref, siteKeys.Ed25519, nowMS, nil)
		})
	return reaffirmationFixture{memberWire: wire, siteKey: siteEd, memberKey: memberEd, sitePublic: siteKeys.Ed25519,
		statusDeadline: statusDeadline, verify: func(nowMS uint64) (VerifiedMembership, error) {
			return verifier.Verify(presentation, nil, sources, nowMS)
		}}
}

func (f reaffirmationFixture) issue(t *testing.T, issuer *ReaffirmationIssuer, n ReaffirmationNonce, now uint64) ([]byte, ReaffirmationChallenge) {
	t.Helper()
	request, err := BuildReaffirmationRequest(f.memberWire, reaffirmationTestSite, now)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := issuer.IssueChallenge(request, n, f.siteKey, f.verify)
	if err != nil {
		t.Fatal(err)
	}
	audience := repeatedBytes32(0x31)
	challenge, err := authenticateReaffirmationChallenge(signed, reaffirmationTestSite, f.sitePublic, audience[:])
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignReaffirmationProofForAudience(signed, f.memberWire, reaffirmationTestSite, f.sitePublic, f.memberKey, now, audience)
	if err != nil {
		t.Fatal(err)
	}
	return proof, challenge
}

func TestReaffirmationIssuerConsumesOneValidProof(t *testing.T) {
	f := newReaffirmationFixture(t, issuerTestTime+600_000)
	shorter := newReaffirmationFixture(t, issuerTestTime+200_000)
	var clock atomic.Uint64
	clock.Store(issuerTestTime)
	issuer, err := NewReaffirmationIssuerForAudience(reaffirmationTestSite, f.sitePublic, 1, func() (uint64, error) { return clock.Load(), nil }, repeatedBytes32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	nonce := ReaffirmationNonce{ID: [16]byte{1}, Nonce: [16]byte{2}}
	proof, challenge := f.issue(t, issuer, nonce, issuerTestTime)
	if challenge.ValidUntil != issuerTestTime+reaffirmationChallengeLifetimeMS {
		t.Fatal("incorrect challenge deadline")
	}
	previous, err := issuer.lookup(nonce.ID)
	if err != nil {
		t.Fatal(err)
	}
	rejected := bytes.Clone(proof)
	parsed, err := DecodeReaffirmationProof(rejected)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Signature[0] ^= 1
	if _, err := issuer.RedeemProof(parsed.Encode(), [16]byte{}, f.siteKey, f.verify); !errors.Is(err, ErrReaffirmationProof) {
		t.Fatalf("invalid proof: %v", err)
	}
	clock.Store(issuerTestTime + 1)
	cached, err := f.verify(issuerTestTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.RedeemProof(proof, [16]byte{}, f.siteKey, func(uint64) (VerifiedMembership, error) { return cached, nil }); !errors.Is(err, ErrTime) {
		t.Fatalf("cached membership was treated as a fresh decision: %v", err)
	}
	if _, err := issuer.RedeemProof(proof, [16]byte{}, f.siteKey, func(uint64) (VerifiedMembership, error) { return VerifiedMembership{}, ErrMembershipRevoked }); !errors.Is(err, ErrMembershipRevoked) {
		t.Fatalf("revoked membership: %v", err)
	}

	type result struct {
		wire []byte
		err  error
	}
	results := make(chan result, 2)
	entered := make(chan struct{}, 2)
	proceed := make(chan struct{})
	verify := func(now uint64) (VerifiedMembership, error) {
		entered <- struct{}{}
		<-proceed
		return shorter.verify(now)
	}
	var workers sync.WaitGroup
	for i := range 2 {
		workers.Go(func() {
			wire, err := issuer.RedeemProof(proof, [16]byte{byte(i)}, f.siteKey, verify)
			results <- result{wire, err}
		})
	}
	<-entered
	<-entered
	close(proceed)
	workers.Wait()
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || len(b.wire) != 0 || !errors.Is(b.err, ErrReaffirmationUnavailable) {
		t.Fatalf("expected one RAC and one refusal: %v, %v", a.err, b.err)
	}
	claim, err := VerifyReaffirmationForAudience(a.wire, reaffirmationTestSite, f.sitePublic[:], clock.Load(), repeatedBytes32(0x31))
	if err != nil || claim.ValidUntil != shorter.statusDeadline {
		t.Fatalf("RAC should use shorter proof-time authority: %v", err)
	}
	if err := claim.CheckMemberBinding(challenge.MemberID, f.memberWire); err != nil {
		t.Fatal(err)
	}
	request, err := BuildReaffirmationRequest(f.memberWire, reaffirmationTestSite, clock.Load())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.IssueChallenge(request, ReaffirmationNonce{ID: [16]byte{3}, Nonce: nonce.Nonce},
		f.siteKey, f.verify); !errors.Is(err, ErrReaffirmationDuplicate) {
		t.Fatalf("retained redeemed nonce reused: %v", err)
	}
	if _, err := issuer.IssueChallenge(request, ReaffirmationNonce{ID: nonce.ID, Nonce: [16]byte{4}},
		f.siteKey, f.verify); !errors.Is(err, ErrReaffirmationDuplicate) {
		t.Fatalf("retained redeemed ID reused: %v", err)
	}
	if _, err := issuer.IssueChallenge(request, ReaffirmationNonce{ID: [16]byte{3}, Nonce: [16]byte{4}},
		f.siteKey, f.verify); !errors.Is(err, ErrReaffirmationCapacity) {
		t.Fatalf("issuer silently discarded its redeemed record: %v", err)
	}
	clock.Store(challenge.ValidUntil)
	if count, err := issuer.EvictExpired(); err != nil || count != 1 {
		t.Fatalf("eviction at expiry: %d, %v", count, err)
	}
	f.issue(t, issuer, nonce, challenge.ValidUntil)
	if err := issuer.consume(previous, challenge.ValidUntil+1); !errors.Is(err, ErrReaffirmationUnavailable) {
		t.Fatalf("stale lookup consumed the new revision: %v", err)
	}
	if _, err := issuer.lookup(nonce.ID); err != nil {
		t.Fatalf("replacement challenge changed after stale lookup: %v", err)
	}
}

func TestReaffirmationIssuerChecksTimeAtConsumptionAndRelease(t *testing.T) {
	f := newReaffirmationFixture(t, issuerTestTime+600_000)
	for _, c := range []struct {
		name           string
		expireAtSample int
		consumed       bool
	}{
		{"expired at consumption", 3, false},
		{"expired at release", 4, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var remaining int
			var expires uint64
			issuer, err := NewReaffirmationIssuerForAudience(reaffirmationTestSite, f.sitePublic, 1, func() (uint64, error) {
				if remaining > 0 {
					remaining--
					if remaining == 0 {
						return expires, nil
					}
				}
				return issuerTestTime, nil
			}, repeatedBytes32(0x31))
			if err != nil {
				t.Fatal(err)
			}
			nonce := ReaffirmationNonce{ID: [16]byte{5}, Nonce: [16]byte{6}}
			proof, challenge := f.issue(t, issuer, nonce, issuerTestTime)
			remaining, expires = c.expireAtSample, challenge.ValidUntil
			if wire, err := issuer.RedeemProof(proof, [16]byte{}, f.siteKey, f.verify); len(wire) != 0 || !errors.Is(err, ErrTime) {
				t.Fatalf("a late RAC escaped: %v", err)
			}
			if _, err := issuer.lookup(nonce.ID); (err != nil) != c.consumed {
				t.Fatalf("unexpected challenge state after expiry: %v", err)
			}
			if _, err := issuer.EvictExpired(); !errors.Is(err, ErrReaffirmationClock) {
				t.Fatalf("issuer accepted a regressed clock: %v", err)
			}
		})
	}
}

func TestReaffirmationIssuerPreservesOriginalAuthorityCeiling(t *testing.T) {
	original := newReaffirmationFixture(t, issuerTestTime+30_000)
	renewed := newReaffirmationFixture(t, issuerTestTime+600_000)
	now := uint64(issuerTestTime)
	issuer, err := NewReaffirmationIssuerForAudience(reaffirmationTestSite, original.sitePublic, 1, func() (uint64, error) { return now, nil }, repeatedBytes32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := original.issue(t, issuer, ReaffirmationNonce{ID: [16]byte{7}, Nonce: [16]byte{8}}, now)
	now++
	badKey := bytes.Clone(original.siteKey)
	badKey[0] ^= 1
	if wire, err := issuer.RedeemProof(proof, [16]byte{}, ed25519.PrivateKey(badKey), renewed.verify); len(wire) != 0 || err == nil {
		t.Fatalf("issuer released a RAC from a malformed signing key: %v", err)
	}
	wire, err := issuer.RedeemProof(proof, [16]byte{}, original.siteKey, renewed.verify)
	if err != nil {
		t.Fatalf("failed signing consumed the challenge: %v", err)
	}
	claim, err := VerifyReaffirmationForAudience(wire, reaffirmationTestSite, original.sitePublic[:], now, repeatedBytes32(0x31))
	if err != nil || claim.ValidUntil != original.statusDeadline {
		t.Fatalf("newer evidence extended the original challenge authority: %v", err)
	}
}
