package credentials

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

func TestLockedFederatedMemberUsesAuthorizedPath(t *testing.T) {
	presentation := lockedPresentation(t)
	if len(presentation.Chain) != 3 || len(presentation.Groups) != 1 {
		t.Fatalf("unexpected locked path dimensions: %d links, %d groups", len(presentation.Chain), len(presentation.Groups))
	}
	sites := []string{"did:web:a.example", "did:web:b.example", "did:web:c.example", loggedMemberIssuer}
	refs := []StatusReference{
		{URL: "https://a.example/status/0.cbor", Index: 2},
		{URL: "https://b.example/status/0.cbor", Index: 2},
		{URL: "https://c.example/status/0.cbor", Index: 2},
	}
	links := lockedDelegationLinks(t, presentation, sites, []byte{0x91, 0x92, 0x93}, refs)
	_, _, anchor := fixtureKeys(t, 0x91)
	policy := FederatedMemberPolicy{Anchor: sites[0], Roots: map[string]KeySet{sites[0]: anchor}, LogID: repeatedBytes32(0x97)}
	ref := lockedCarrierCheckpoint(t)
	path, err := verifyDelegationLinks(links, []transparency.CheckpointReference{ref, ref, ref},
		policy.Anchor, anchor, policy.LogID, loggedMemberTime)
	if err != nil {
		t.Fatal(err)
	}
	memberRef := StatusReference{URL: "https://d.example/status/0.cbor", Index: 1}
	member := FederatedEvidence{
		Wire: presentation.Member, Status: signedStatusObservation(t, loggedMemberIssuer, 0x96, 0, memberRef, nil),
	}
	groupStatusRef := StatusReference{URL: "https://a.example/group-status/0.cbor", Index: 7}
	group := FederatedEvidence{
		Wire: presentation.Groups[0], Status: signedStatusObservation(t, policy.Anchor, 0x91, 0, groupStatusRef, nil),
	}
	validated, err := policy.verifyEvidence(member, ref, path, []FederatedEvidence{group}, []transparency.CheckpointReference{ref}, loggedMemberTime)
	if err != nil || validated.Claim.Issuer != loggedMemberIssuer || len(validated.Capabilities) != 2 ||
		!slices.Contains(validated.Capabilities, "mesh.peer") || !slices.Contains(validated.Capabilities, "mesh.bootstrap") {
		t.Fatalf("expected logged member and its scoped Group authorization: %v", err)
	}

	restricted, restrictedRef := signedFederationGroup(t, policy.LogID, sites,
		[]string{"mesh.peer", "audit.read"}, 0x41)
	validated, err = policy.verifyEvidence(member, ref, path, []FederatedEvidence{group, restricted},
		[]transparency.CheckpointReference{ref, restrictedRef}, loggedMemberTime)
	if err != nil || !slices.Equal(validated.Capabilities, []string{"mesh.peer"}) {
		t.Fatalf("applicable Group should narrow final scope without adding authority: %v", err)
	}

	first, firstRef := signedFederationGroup(t, policy.LogID, sites[:3], []string{"mesh.peer"}, 0x42)
	second, secondRef := signedFederationGroup(t, policy.LogID, sites[2:], []string{"mesh.peer"}, 0x43)
	revoked := group
	revoked.Status = signedStatusObservation(t, policy.Anchor, 0x91, 1, groupStatusRef, &group.Status)
	for _, test := range []struct {
		name     string
		groups   []FederatedEvidence
		refs     []transparency.CheckpointReference
		expected error
	}{
		{"missing Group", nil, nil, ErrTransitivity},
		{"partial Group union", []FederatedEvidence{first, second}, []transparency.CheckpointReference{firstRef, secondRef}, ErrTransitivity},
		{"revoked Group", []FederatedEvidence{revoked}, []transparency.CheckpointReference{ref}, ErrFederatedStatusRevoked},
		{"invalid additional receipt", []FederatedEvidence{group, restricted}, []transparency.CheckpointReference{ref, ref}, ErrLoggedReceipt},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := policy.verifyEvidence(member, ref, path, test.groups, test.refs, loggedMemberTime)
			if !errors.Is(err, test.expected) || result.Claim != nil {
				t.Fatalf("expected no admission and %v, got %v", test.expected, err)
			}
		})
	}
}

func signedFederationGroup(t *testing.T, logID [32]byte, sites, scopes []string, id byte) (FederatedEvidence, transparency.CheckpointReference) {
	t.Helper()
	const issuer = "did:web:a.example"
	ref := StatusReference{URL: "https://a.example/group-status/0.cbor", Index: 7}
	group := FederationGroupClaim{
		ID: [16]byte{id}, Issuer: issuer, MemberSites: sites, Capabilities: scopes,
		ValidFrom: loggedMemberTime - 1_000, ValidUntil: loggedMemberTime + 1_000, Status: ref,
	}
	payload, err := group.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ed, ml, keys := fixtureKeys(t, 0x91)
	envelope, err := cose.Sign(cose.Hybrid44, payload, "federation-group", nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}
	logged, root := logSingleLeaf(t, wire, "federation-group", keys, logID)
	status := signedStatusObservation(t, issuer, 0x91, 0, ref, nil)
	return FederatedEvidence{Wire: logged, Status: status}, transparency.CheckpointReference{TreeSize: 1, RootHash: root}
}

func TestFederatedMemberWithAuthenticatedCheckpoint(t *testing.T) {
	const anchorDID = "did:web:a.example"
	const memberIssuer = "did:web:b.example"
	presentation := lockedPresentation(t)
	if len(presentation.Chain) == 0 {
		t.Fatal("locked carrier has no delegation")
	}
	loggedLink, err := decodeLoggedHybrid44(presentation.Chain[0], maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	loggedMember, err := decodeLoggedHybrid44(presentation.Member, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := DecodeMemberClaim(loggedMember.envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	claim.Issuer = memberIssuer
	claim.Status = StatusReference{URL: "https://b.example/status/0.cbor", Index: 1}
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ed, ml, issuer := fixtureKeys(t, 0x92)
	envelope, err := cose.Sign(cose.Hybrid44, payload, "member-vc", nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	memberWire, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}

	_, _, anchor := fixtureKeys(t, 0x91)
	fixture := signedRootTransitionCheckpoint(t)
	logID := fixture.pin.LogID()
	linkLeaf := prepareFixtureLeaf(t, loggedLink.wire, "x-site-trust", anchor, logID)
	memberLeaf := prepareFixtureLeaf(t, memberWire, "member-vc", issuer, logID)
	root := sha256.Sum256(append(append([]byte{1}, linkLeaf.hash[:]...), memberLeaf.hash[:]...))
	checkpoint := signFixtureCheckpoint(t, fixture, 2, root).Receipt()

	linkStatus := StatusReference{URL: "https://a.example/status/0.cbor", Index: 2}
	link := LoggedDelegation{
		Wire:   linkLeaf.encode(logID, 0, 2, root, [][32]byte{memberLeaf.hash}),
		Status: signedStatusObservation(t, anchorDID, 0x91, 0, linkStatus, nil), Checkpoint: checkpoint,
	}
	member := FederatedEvidence{
		Wire:   memberLeaf.encode(logID, 1, 2, root, [][32]byte{linkLeaf.hash}),
		Status: signedStatusObservation(t, memberIssuer, 0x92, 0, claim.Status, nil), Checkpoint: checkpoint,
	}
	policy := FederatedMemberPolicy{Anchor: anchorDID, Roots: map[string]KeySet{anchorDID: anchor}, LogID: logID}
	got, err := policy.Verify(member, []LoggedDelegation{link}, nil, loggedMemberTime)
	if err != nil || got.Claim.Thumbprint != claim.Thumbprint || len(got.Capabilities) != 2 {
		t.Fatalf("expected delegated member under the signed two-leaf checkpoint: %v", err)
	}
}
