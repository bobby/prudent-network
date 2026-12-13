//go:build linux || darwin

package credentials

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	cEd, _, cKeys := fixtureKeys(t, 0x93)
	dEd, dML, dKeys := fixtureKeys(t, 0x96)
	newArtifact := func(c *cose.Envelope) []byte {
		t.Helper()
		wire, err := c.Encode()
		if err != nil {
			t.Fatal(err)
		}
		// A synthetic entry starts with an empty inclusion path. The
		// independent tlog oracle replaces its log identity and proof below.
		return loggedFixtureBytes(loggedHybrid44{wire: wire, size: 1})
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
		direct, directWithChain                             bool
		want                                                error
	}{
		{name: "complete multihop", groups: []loggedTestArtifact{narrow}},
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
			entries = append(entries, c.groups...)
			logged, log, receipt := signedLoggedTestArtifacts(t, now, entries)
			presentation := Presentation{Member: loggedFixtureBytes(logged[0])}
			if !c.direct || c.directWithChain {
				for _, link := range logged[1:4] {
					presentation.Chain = append(presentation.Chain, loggedFixtureBytes(link))
				}
			}
			for _, group := range logged[5:] {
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
				bits := []byte{0}
				if c.revokedIssuer == source.issuer && c.revokedIndex == source.revokedIndex {
					bits[0] = 0x80 >> source.revokedIndex
				}
				var compressed bytes.Buffer
				w := gzip.NewWriter(&compressed)
				if _, err := w.Write(bits); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				claim := StatusBucketClaim{Issuer: source.issuer, URL: source.url, Size: 8,
					IssuedAtMS: now, ValidUntilMS: now + 10_000, Compressed: compressed.Bytes()}
				payload, err := claim.Encode()
				if err != nil {
					t.Fatal(err)
				}
				signed, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, secret, nil)
				if err != nil {
					t.Fatal(err)
				}
				bucket, err := signed.Encode()
				if err != nil {
					t.Fatal(err)
				}
				floor, err = status.Observe(floor, bucket, source.issuer, StatusReference{URL: source.url}, now)
				if err != nil {
					t.Fatal(err)
				}
			}
			policy := MembershipPolicy{TrustedRoots: map[string]KeySet{anchor: aKeys}, Log: log,
				Receipt: func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
					if ref != receipt.Reference() {
						return transparency.CheckpointReceipt{}, ErrCredentialReceipt
					}
					return receipt, nil
				},
				Status: func(issuer string, ref StatusReference, time uint64) (StatusObservation, error) {
					return status.CurrentObservation(floor, issuer, ref, time)
				}}
			deltas := [][]byte{loggedFixtureBytes(logged[4])}
			wantScopes := []string{"mesh.peer"}
			if c.direct {
				deltas = nil
				wantScopes = []string{"mesh.bootstrap", "mesh.peer"}
			}
			result, err := VerifyMembership(wire, deltas, policy, now)
			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Fatalf("wanted %v, got %v", c.want, err)
				}
				return
			}
			if err != nil || !slices.Equal(result.Scopes, wantScopes) || result.ValidUntilMS != now+10_000 {
				t.Fatalf("membership = %+v, %v", result.Scopes, err)
			}
			if _, err := VerifyMembership(wire, deltas, policy, now+10_000); !errors.Is(err, ErrTime) {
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
				env, err := cose.Sign(cose.Sign1, payload, "reaffirmation-challenge", nil, aEd, nil)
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
			proof, err := SignReaffirmationProof(signed, logged[0].wire, anchor, aKeys.Ed25519, memberKey, now)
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
			if err := VerifyReaffirmationProof(proof, signed, anchor, aKeys.Ed25519, forged, now); !errors.Is(err, ErrTime) {
				t.Fatalf("accepted caller-constructed membership as verified: %v", err)
			}
		})
	}
}
