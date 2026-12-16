//go:build linux || darwin

package credentials

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

func TestGoMembershipFederationPolicy(t *testing.T) {
	const (
		now    = 1_750_000_000_000
		anchor = "did:web:a.example"
		siteB  = "did:web:b.example"
		siteC  = "did:web:c.example"
		issuer = "did:web:d.example"
	)
	file, err := os.ReadFile(filepath.Join(carrierCorpus, "positive/vc-presentation-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	rust, err := DecodePresentation(file)
	if err != nil {
		t.Fatal(err)
	}
	aEd, aML, aKeys := fixtureKeys(t, 0x91)
	bEd, bML, bKeys := fixtureKeys(t, 0x92)
	cEd, cML, cKeys := fixtureKeys(t, 0x93)
	dEd, dML, dKeys := fixtureKeys(t, 0x96)
	newArtifact := func(c *cose.Envelope) []byte {
		t.Helper()
		wire, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		// A synthetic entry starts with an empty inclusion path. The
		// independent tlog oracle replaces its log identity and proof below.
		return loggedFixtureBytes(loggedEnvelope{wire: wire, size: 1})
	}
	group := func(capabilities, sites []string) loggedTestArtifact {
		t.Helper()
		claim := FederationGroupClaim{Issuer: anchor, MemberSites: sites, Capabilities: capabilities,
			ValidFrom: now - 1000, ValidUntil: now + 80_000,
			Status: StatusReference{URL: "https://a.example/group-status/0.cbor", Index: 7}}
		wire, err := claim.Encode()
		if err != nil {
			t.Fatal(err)
		}
		env, err := cose.Sign(cose.Hybrid44, wire, "federation-group", nil, aEd, aML)
		if err != nil {
			t.Fatal(err)
		}
		return loggedTestArtifact{newArtifact(env), "federation-group", aKeys}
	}
	overreach := func() loggedTestArtifact {
		t.Helper()
		logged, err := decodeLoggedHybrid44(rust.Chain[1], maxCarrierCredential)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := DecodeXSiteClaim(logged.envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		claim.Capabilities = append(claim.Capabilities, "audit.read")
		payload, err := claim.Encode()
		if err != nil {
			t.Fatal(err)
		}
		env, err := cose.Sign(cose.Hybrid44, payload, "x-site-trust", nil, bEd, bML)
		if err != nil {
			t.Fatal(err)
		}
		return loggedTestArtifact{newArtifact(env), "x-site-trust", bKeys}
	}
	memberBundle, err := decodeLoggedHybrid44(rust.Member, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	member, err := DecodeMemberClaim(memberBundle.envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	deltaClaim := CapabilityDeltaClaim{Issuer: issuer, Added: []string{"audit.read", "mesh.bootstrap"},
		MemberID:  member.ID,
		ValidFrom: now - 1000, ValidUntil: now + 80_000,
		Status: StatusReference{URL: "https://d.example/status/0.cbor", Index: 3}}
	deltaWire, err := deltaClaim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	delta, err := cose.Sign(cose.Hybrid44, deltaWire, "capability-delta", nil, dEd, dML)
	if err != nil {
		t.Fatal(err)
	}
	signedDelta := func(claim CapabilityDeltaClaim) loggedTestArtifact {
		t.Helper()
		payload, err := claim.Encode()
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := cose.Sign(cose.Hybrid44, payload, "capability-delta", nil, dEd, dML)
		if err != nil {
			t.Fatal(err)
		}
		return loggedTestArtifact{newArtifact(envelope), "capability-delta", dKeys}
	}
	earlierRemoval, laterAddition := deltaClaim, deltaClaim
	earlierRemoval.ID, laterAddition.ID = [16]byte{1}, [16]byte{2}
	earlierRemoval.Added = nil
	earlierRemoval.Removed = []string{"mesh.peer"}
	laterAddition.ValidFrom = now - 500
	laterAddition.Added = []string{"mesh.peer", "mesh.bootstrap", "audit.read"}
	laterAddition.Status.Index = 4
	reverseChronology := []loggedTestArtifact{signedDelta(laterAddition), signedDelta(earlierRemoval)}

	narrow := group([]string{"mesh.peer"}, []string{anchor, siteB, siteC, issuer})
	partialA := group([]string{"mesh.peer"}, []string{anchor, siteB, issuer})
	partialB := group([]string{"mesh.peer"}, []string{anchor, siteC, issuer})

	directMember := *member
	directMember.Issuer = anchor
	directMember.Status.URL = "https://a.example/status/0.cbor"
	payload, err := directMember.Encode()
	if err != nil {
		t.Fatal(err)
	}
	directEnvelope, err := cose.Sign(cose.Hybrid44, payload, "member-vc", nil, aEd, aML)
	if err != nil {
		t.Fatal(err)
	}
	direct := loggedTestArtifact{newArtifact(directEnvelope), "member-vc", aKeys}

	for _, c := range []struct {
		name                                                string
		groups                                              []loggedTestArtifact
		revokedIssuer                                       string
		revokedIndex                                        int
		replaceLink, disconnect, omitStatus, wrongStatusKey bool
		direct, directWithChain, reorderDeltas              bool
		scoped                                              bool
		want                                                error
	}{
		{name: "complete multihop", groups: []loggedTestArtifact{narrow}},
		{name: "same issuer keys across different audiences", groups: []loggedTestArtifact{narrow}, scoped: true},
		{name: "signed delta order and both scope ceilings", groups: []loggedTestArtifact{narrow}, reorderDeltas: true},
		{name: "direct trust", direct: true},
		{name: "direct trust rejects an unused chain", direct: true, directWithChain: true, want: ErrMembershipChain},
		{name: "partial groups cannot be combined", groups: []loggedTestArtifact{partialA, partialB}, want: ErrMembershipGroup},
		{name: "transitivity requires a group", want: ErrMembershipGroup},
		{name: "reject a signed scope overreach", groups: []loggedTestArtifact{narrow}, replaceLink: true, want: ErrScope},
		{name: "reject an out of order path", groups: []loggedTestArtifact{narrow}, disconnect: true, want: ErrMembershipChain},
		{name: "reject revoked link", groups: []loggedTestArtifact{narrow}, revokedIssuer: siteB, revokedIndex: 2, want: ErrMembershipRevoked},
		{name: "reject revoked group", groups: []loggedTestArtifact{narrow}, revokedIssuer: anchor, revokedIndex: 7, want: ErrMembershipRevoked},
		{name: "reject revoked delta", groups: []loggedTestArtifact{narrow}, revokedIssuer: issuer, revokedIndex: 3, want: ErrMembershipRevoked},
		{name: "reject missing link status", groups: []loggedTestArtifact{narrow}, omitStatus: true, want: ErrStatusHistoryMissing},
		{name: "reject unexpected status issuer key", groups: []loggedTestArtifact{narrow}, wrongStatusKey: true, want: ErrStatusReference},
	} {
		t.Run(c.name, func(t *testing.T) {
			entries := []loggedTestArtifact{
				{rust.Member, "member-vc", dKeys},
				{rust.Chain[0], "x-site-trust", aKeys},
				{rust.Chain[1], "x-site-trust", bKeys},
				{rust.Chain[2], "x-site-trust", cKeys},
				{newArtifact(delta), "capability-delta", dKeys},
			}
			if c.replaceLink {
				entries[2] = overreach()
			}
			if c.disconnect {
				entries[2], entries[3] = entries[3], entries[2]
			}
			if c.direct {
				entries[0] = direct
			}
			if c.reorderDeltas {
				entries = append(entries[:4], reverseChronology...)
			}
			groupStart := len(entries)
			entries = append(entries, c.groups...)
			audience := repeatedBytes32(0x31)
			var binding []byte
			if c.scoped {
				binding = audience[:]
				type fixtureSigner struct {
					ed ed25519.PrivateKey
					ml *mldsa.PrivateKey
				}
				signers := map[[32]byte]fixtureSigner{
					aKeys.Ed25519: {aEd, aML},
					bKeys.Ed25519: {bEd, bML},
					cKeys.Ed25519: {cEd, cML},
					dKeys.Ed25519: {dEd, dML},
				}
				for i, entry := range entries {
					logged, err := decodeLoggedHybrid44(entry.wire, maxCarrierCredential)
					if err != nil {
						t.Fatal(err)
					}
					signer := signers[entry.issuer.Ed25519]
					signed, err := cose.Sign(cose.Hybrid44, logged.envelope.Payload, entry.purpose, binding, signer.ed, signer.ml)
					if err != nil {
						t.Fatal(err)
					}
					entries[i].wire = newArtifact(signed)
				}
			}
			logged, log, receipt, _, _ := signedLoggedTestCorpusBinding(t, now, entries, binding)
			presentation := Presentation{Member: loggedFixtureBytes(logged[0])}
			if !c.direct || c.directWithChain {
				for _, link := range logged[1:4] {
					presentation.Chain = append(presentation.Chain, loggedFixtureBytes(link))
				}
			}
			for _, group := range logged[groupStart:] {
				presentation.Groups = append(presentation.Groups, loggedFixtureBytes(group))
			}
			wire, err := presentation.Encode()
			if err != nil {
				t.Fatal(err)
			}

			pins := map[string][32]byte{anchor: aKeys.Ed25519, siteB: bKeys.Ed25519,
				siteC: cKeys.Ed25519, issuer: dKeys.Ed25519}
			if c.wrongStatusKey {
				pins[siteB] = aKeys.Ed25519
			}
			dir := filepath.Join(t.TempDir(), "protected")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			floor, err := InitializeStatusHistory(dir, repeatedBytes32(71))
			if err != nil {
				t.Fatal(err)
			}
			status, err := OpenStatusHistory(dir, pins, floor)
			if err != nil {
				t.Fatal(err)
			}
			defer status.Close()
			for _, source := range []struct {
				issuer, url  string
				key          []byte
				revokedIndex int
			}{
				{anchor, "https://a.example/status/0.cbor", aEd, -1},
				{siteB, "https://b.example/status/0.cbor", bEd, 2},
				{siteC, "https://c.example/status/0.cbor", cEd, -1},
				{issuer, "https://d.example/status/0.cbor", dEd, 3},
				{anchor, "https://a.example/group-status/0.cbor", aEd, 7},
			} {
				if c.omitStatus && source.issuer == siteB {
					continue
				}
				secret := source.key
				if c.wrongStatusKey && source.issuer == siteB {
					secret = aEd
				}
				var bits byte
				if c.revokedIssuer == source.issuer && c.revokedIndex == source.revokedIndex {
					bits = 0x80 >> source.revokedIndex
				}
				claim := StatusBucketClaim{Issuer: source.issuer, URL: source.url, Size: 8,
					IssuedAtMS: now, ValidUntilMS: now + 10_000}
				floor = publishMembershipStatus(t, status, floor, claim, secret, bits)

			}
			verifier, err := NewMembershipVerifier(map[string]KeySet{anchor: aKeys}, log)
			if err != nil {
				t.Fatal(err)
			}
			sources := status.MembershipSources(floor,
				func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
					if ref != receipt.Reference() {
						return transparency.CheckpointReceipt{}, ErrCredentialReceipt
					}
					return receipt, nil
				})
			deltas := make([][]byte, 0, groupStart-4)
			for _, item := range logged[4:groupStart] {
				deltas = append(deltas, loggedFixtureBytes(item))
			}
			wantScopes := []string{"mesh.peer"}
			if c.direct {
				deltas = nil
				wantScopes = []string{"mesh.bootstrap", "mesh.peer"}
			}
			if c.scoped {
				if _, err := verifier.Verify(wire, deltas, sources, now); err == nil {
					t.Fatal("accepted scoped authority with an empty expected binding")
				}
				other := audience
				other[31] ^= 1
				wrong, err := verifier.WithAdmissionAudience(other)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := wrong.Verify(wire, deltas, sources, now); err == nil {
					t.Fatal("accepted authority from another deployment with the same roots")
				}
				verifier, err = verifier.WithAdmissionAudience(audience)
				if err != nil {
					t.Fatal(err)
				}
			}
			result, err := verifier.Verify(wire, deltas, sources, now)
			if c.name == "complete multihop" {
				livePublicationRoundTrip(t, verifier, wire, deltas, presentation, sources, now)
			}

			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Fatalf("wanted %v, got %v", c.want, err)
				}
				clock := func() (uint64, error) { return now, nil }
				if _, err := verifier.VerifyWithLivePublication(t.Context(), wire, deltas, sources, nil, clock); !errors.Is(err, c.want) {
					t.Fatalf("invalid evidence reached the publication stage: %v", err)
				}
				return
			}
			if err != nil || !slices.Equal(result.Scopes, wantScopes) || result.ValidUntilMS != now+10_000 {
				t.Fatalf("membership = %+v, %v", result.Scopes, err)
			}
			if _, err := verifier.Verify(wire, deltas, sources, now+10_000); !errors.Is(err, ErrTime) {
				t.Fatalf("membership survived status expiry: %v", err)
			}
			memberKey, _, _ := fixtureKeys(t, 0x94)
			challenge := ReaffirmationChallenge{ID: [16]byte{1}, Nonce: [16]byte{2}, MemberID: result.Member.ID,
				Digest: memberCredentialDigest(logged[0].wire), Site: anchor, SiteTimestamp: now,
				ValidUntil: now + 5_000, AuthorityValidUntil: result.ValidUntilMS}
			signChallenge := func(c ReaffirmationChallenge) []byte {
				t.Helper()
				payload, err := c.Encode()
				if err != nil {
					t.Fatal(err)
				}
				env, err := cose.Sign(cose.Sign1, payload, "reaffirmation-challenge", binding, aEd, nil)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := env.Encode()
				if err != nil {
					t.Fatal(err)
				}
				return signed
			}
			signed := signChallenge(challenge)
			if !c.scoped {
				if err := VerifyReaffirmationProof(nil, signed, anchor, aKeys.Ed25519, result, now); !errors.Is(err, ErrMembershipPolicy) {
					t.Fatalf("unscoped response proved membership: %v", err)
				}
			}
			if c.scoped {
				proof, err := SignReaffirmationProofForAudience(signed, logged[0].wire, anchor, aKeys.Ed25519, memberKey, now, audience)
				if err != nil {
					t.Fatal(err)
				}
				if err := VerifyReaffirmationProof(proof, signed, anchor, aKeys.Ed25519, result, now); err != nil {
					t.Fatal(err)
				}
				changed := challenge
				changed.Nonce[0] ^= 1
				if err := VerifyReaffirmationProof(proof, signChallenge(changed), anchor, aKeys.Ed25519, result, now); !errors.Is(err, ErrReaffirmationProof) {
					t.Fatalf("proof transferred to a different signed challenge: %v", err)
				}
				forged := VerifiedMembership{Member: result.Member, ValidUntilMS: result.ValidUntilMS}
				if err := VerifyReaffirmationProof(proof, signed, anchor, aKeys.Ed25519, forged, now); !errors.Is(err, ErrMembershipPolicy) {
					t.Fatalf("accepted caller-constructed membership as verified: %v", err)
				}
				reaffirmationIssuer, err := NewReaffirmationIssuerForAudience(anchor, aKeys.Ed25519, 8,
					func() (uint64, error) { return now, nil }, audience)
				if err != nil {
					t.Fatal(err)
				}
				request, err := BuildReaffirmationRequest(logged[0].wire, anchor, now)
				if err != nil {
					t.Fatal(err)
				}
				verify := func(at uint64) (VerifiedMembership, error) { return verifier.Verify(wire, deltas, sources, at) }
				signed, err := reaffirmationIssuer.IssueChallenge(request,
					ReaffirmationNonce{ID: [16]byte{3}, Nonce: [16]byte{4}}, aEd, verify)
				if err != nil {
					t.Fatal(err)
				}
				other := audience
				other[31] ^= 1
				if _, err := SignReaffirmationProofForAudience(
					signed, logged[0].wire, anchor, aKeys.Ed25519, memberKey, now, other,
				); err == nil {
					t.Fatal("signed a challenge scoped to another deployment")
				}
				reply, err := SignReaffirmationProofForAudience(
					signed, logged[0].wire, anchor, aKeys.Ed25519, memberKey, now, audience,
				)
				if err != nil {
					t.Fatal(err)
				}
				issued, err := reaffirmationIssuer.RedeemProof(reply, [16]byte{5}, aEd, verify)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := VerifyReaffirmationForAudience(issued, anchor, aKeys.Ed25519[:], now, other); err == nil {
					t.Fatal("reaffirmation verified in another deployment")
				}
				if _, err := verifier.VerifyReaffirmationLiveness(issued, result, anchor, status, floor, now); err != nil {
					t.Fatal(err)
				}
			}
			bootstrap := SignedBootstrap{Signer: presentation.Member, Chain: presentation.Chain, Groups: presentation.Groups}
			network := [5]byte{0x12, 0x34, 0x56, 0x78, 0x90}
			list := BootstrapList{NetworkGID: network, ValidFromMS: now - 1, ValidUntilMS: now + 5_000}
			bootEd, bootML, _ := fixtureKeys(t, 0x94)
			payload, err := list.Encode()
			if err != nil {
				t.Fatal(err)
			}
			env, err := cose.Sign(cose.Hybrid44, payload, "bootstrap-list", nil, bootEd, bootML)
			if err != nil {
				t.Fatal(err)
			}
			wrap := func() []byte {
				t.Helper()
				bootstrap.Envelope, err = env.Encode()
				if err != nil {
					t.Fatal(err)
				}
				wire, err := bootstrap.Encode()
				if err != nil {
					t.Fatal(err)
				}
				return wire
			}
			bootstrapWire := wrap()
			verifiedList, err := verifier.VerifySignedBootstrap(bootstrapWire, network, sources, now)
			if c.direct {
				if err != nil || verifiedList.List.NetworkGID != network || verifiedList.ValidUntilMS != list.ValidUntilMS {
					t.Fatalf("bootstrap result used the wrong authority: %+v, %v", verifiedList, err)
				}
				wrongNetwork := network
				wrongNetwork[0] ^= 1
				if _, err := verifier.VerifySignedBootstrap(bootstrapWire, wrongNetwork, sources, now); !errors.Is(err, ErrBootstrapNetwork) {
					t.Fatalf("bootstrap accepted a different network: %v", err)
				}
				if _, err := verifier.VerifySignedBootstrap(bootstrapWire, network, sources, list.ValidUntilMS); !errors.Is(err, ErrTime) {
					t.Fatalf("bootstrap accepted its exclusive expiry: %v", err)
				}
				env.MLSignature[0] ^= 1
				if _, err := verifier.VerifySignedBootstrap(wrap(), network, sources, now); err == nil {
					t.Fatal("bootstrap accepted a changed ML-DSA signature")
				}
			} else if !errors.Is(err, ErrBootstrapScope) {
				t.Fatalf("federation group cap did not restrict bootstrap authorization: %v", err)
			}
			if c.direct {
				return
			}
			rac := ReaffirmationClaim{MemberID: result.Member.ID, CredentialDigest: challenge.Digest,
				Issuer: anchor, IssuedAt: now, ValidUntil: now + 20_000}
			token := signMembershipRAC(t, rac, aEd, binding)
			if !c.scoped {
				if _, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, floor, now); !errors.Is(err, ErrMembershipPolicy) {
					t.Fatalf("unscoped approval established liveness: %v", err)
				}
				return
			}
			if live, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, floor, now); err != nil || live.ValidUntilMS != now+10_000 {
				t.Fatalf("cached liveness inherited the wrong authority deadline: %v", err)
			}
			independentVerifier, err := NewMembershipVerifier(map[string]KeySet{anchor: aKeys}, log)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := independentVerifier.VerifyReaffirmationLiveness(token, result, anchor, status, floor, now); !errors.Is(err, ErrMembershipContext) {
				t.Fatalf("cached membership transferred to a different verifier: %v", err)
			}
			otherFloor := floor
			otherFloor.StoreID[0] ^= 1
			if _, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, otherFloor, now); !errors.Is(err, ErrMembershipContext) {
				t.Fatalf("cached membership accepted another store namespace: %v", err)
			}
			rac.CredentialDigest[0] ^= 1
			if _, err := verifier.VerifyReaffirmationLiveness(signMembershipRAC(t, rac, aEd, binding), result, anchor, status, floor, now); !errors.Is(err, ErrCredentialReference) {
				t.Fatalf("cached membership accepted a different signed RAC digest: %v", err)
			}
			refresh := StatusBucketClaim{Issuer: siteB, URL: "https://b.example/status/0.cbor", Size: 8,
				IssuedAtMS: now + 1, ValidUntilMS: now + 20_000, Generation: 1}
			newFloor := publishMembershipStatus(t, status, floor, refresh, bEd, 0)
			if live, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, newFloor, now+1); err != nil || live.ValidUntilMS != now+10_000 {
				t.Fatalf("refreshed status extended cached authority: %v", err)
			}
			shorter := refresh
			shorter.IssuedAtMS++
			shorter.ValidUntilMS = now + 5000
			shorter.Generation++
			newFloor = publishMembershipStatus(t, status, newFloor, shorter, bEd, 0)
			if live, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, newFloor, now+2); err != nil || live.ValidUntilMS != shorter.ValidUntilMS {
				t.Fatalf("cached liveness ignored a shorter status publication: %v", err)
			}
			if _, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, newFloor, now+1); !errors.Is(err, ErrStatusRollback) {
				t.Fatalf("cached liveness did not enforce the retained clock floor: %v", err)
			}
			if _, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, newFloor, now+5000); !errors.Is(err, ErrTime) {
				t.Fatalf("cached liveness survived the shorter status expiry: %v", err)
			}
			shorter.IssuedAtMS++
			shorter.Generation++
			newFloor = publishMembershipStatus(t, status, newFloor, shorter, bEd, 0x80>>2)
			if _, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, newFloor, now+3); !errors.Is(err, ErrStatusKnownRevoked) {
				t.Fatalf("cached liveness survived a retained intermediate revocation: %v", err)
			}
			if _, err := verifier.VerifyReaffirmationLiveness(token, result, anchor, status, floor, now+3); !errors.Is(err, ErrStatusHistoryContinuity) {
				t.Fatalf("cached liveness accepted a stale retained floor: %v", err)
			}
		})
	}
}

func publishMembershipStatus(t *testing.T, store *StatusHistory, floor StatusHistoryFloor, claim StatusBucketClaim,
	secret ed25519.PrivateKey, bits byte) StatusHistoryFloor {
	t.Helper()
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write([]byte{bits}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	claim.Compressed = compressed.Bytes()
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, secret, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	next, err := store.Observe(floor, wire, claim.Issuer, StatusReference{URL: claim.URL, Bucket: claim.Bucket}, claim.IssuedAtMS)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func signMembershipRAC(t *testing.T, claim ReaffirmationClaim, key ed25519.PrivateKey, binding []byte) []byte {
	t.Helper()
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	env, err := cose.Sign(cose.Sign1, payload, "reaffirmation", binding, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := env.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func livePublicationRoundTrip(t *testing.T, verifier *MembershipVerifier, wire []byte, deltas [][]byte,
	presentation Presentation, sources MembershipSources, now uint64) {
	t.Helper()
	hosts := []string{"a.example", "b.example", "c.example"}
	siteLinks := map[string][]byte{}
	for i, host := range hosts {
		siteLinks[host] = presentation.Chain[i]
	}
	var hideLast atomic.Bool
	var pulls atomic.Int32
	resolver := newLoopbackDIDResolver(t, hosts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "did:web:" + r.Host
		switch r.URL.Path {
		case "/.well-known/did.json":
			fmt.Fprintf(w, `{"id":%q,"service":[{"id":"#bundle","type":"XSiteTrustBundle","serviceEndpoint":%q}]}`,
				issuer, "https://"+r.Host+"/bundle")
		case "/bundle":
			pulls.Add(1)
			bundle := XSiteTrustBundle{Issuer: issuer, PublishedMS: now}
			if r.Host != "c.example" || !hideLast.Load() {
				bundle.TCs = [][]byte{siteLinks[r.Host]}
			}
			body, err := bundle.Encode()
			if err != nil {
				t.Errorf("fixture bundle: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Write(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	clock := func() (uint64, error) { return now, nil }
	admitted, err := verifier.VerifyWithLivePublication(t.Context(), wire, deltas, sources, resolver, clock)
	if err != nil || !slices.Equal(admitted.Scopes, []string{"mesh.peer"}) || pulls.Load() != 3 {
		t.Fatalf("live three-link admission = %v, %v; pulls = %d", admitted.Scopes, err, pulls.Load())
	}
	hideLast.Store(true)
	if _, err := verifier.VerifyWithLivePublication(t.Context(), wire, deltas, sources, resolver, clock); !errors.Is(err, ErrChainPublication) {
		t.Fatalf("removed final link: %v", err)
	}
	hideLast.Store(false)
	reads := 0
	expiresDuringPull := func() (uint64, error) {
		reads++
		if reads == 1 {
			return now, nil
		}
		return now + 10_000, nil
	}
	if _, err := verifier.VerifyWithLivePublication(t.Context(), wire, deltas, sources, resolver, expiresDuringPull); !errors.Is(err, ErrTime) {
		t.Fatalf("status that expired during publication checks: %v", err)
	}
	invalidReceipt := sources
	invalidReceipt.receipt = func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
		return transparency.CheckpointReceipt{}, ErrCredentialReceipt
	}
	previousPulls := pulls.Load()
	if _, err := verifier.VerifyWithLivePublication(context.Background(), wire, deltas, invalidReceipt, resolver, clock); !errors.Is(err, ErrCredentialReceipt) || pulls.Load() != previousPulls {
		t.Fatalf("missing transparency evidence reached discovery: %v", err)
	}
}
