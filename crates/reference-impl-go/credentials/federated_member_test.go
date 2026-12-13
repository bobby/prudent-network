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
	validated, err := policy.verifyEvidence(member, ref, path, nil, []FederatedEvidence{group}, []transparency.CheckpointReference{ref}, loggedMemberTime)
	if err != nil || validated.Claim.Issuer != loggedMemberIssuer || len(validated.Capabilities) != 2 ||
		!slices.Contains(validated.Capabilities, "mesh.peer") || !slices.Contains(validated.Capabilities, "mesh.bootstrap") {
		t.Fatalf("expected logged member and its scoped Group authorization: %v", err)
	}

	restricted, restrictedRef := signedFederationGroup(t, policy.LogID, sites,
		[]string{"mesh.peer", "audit.read"}, 0x41)
	validated, err = policy.verifyEvidence(member, ref, path, nil, []FederatedEvidence{group, restricted},
		[]transparency.CheckpointReference{ref, restrictedRef}, loggedMemberTime)
	if err != nil || !slices.Equal(validated.Capabilities, []string{"mesh.peer"}) {
		t.Fatalf("applicable Group should narrow final scope without adding authority: %v", err)
	}

	removed, readded := fixtureDeltas(t, validated.Claim.ID, policy.LogID)
	for _, test := range []struct {
		name   string
		deltas []referencedDelta
		want   []string
	}{
		{"publication order and both ceilings", []referencedDelta{readded, removed}, []string{"mesh.peer"}},
		{"remove and keep withheld", []referencedDelta{removed}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := policy.verifyEvidence(member, ref, path, test.deltas, []FederatedEvidence{group, restricted},
				[]transparency.CheckpointReference{ref, restrictedRef}, loggedMemberTime)
			if err != nil || !slices.Equal(got.Capabilities, test.want) {
				t.Fatalf("effective capped scopes = %v, want %v: %v", got.Capabilities, test.want, err)
			}
		})
	}
	wrongID := validated.Claim.ID
	wrongID[15] ^= 1
	_, foreign := fixtureDeltas(t, wrongID, policy.LogID)
	revokedDelta := readded
	deltaStatusRef := StatusReference{URL: "https://d.example/delta-status/0.cbor", Index: 4}
	revokedDelta.evidence.Status = signedStatusObservation(t, loggedMemberIssuer, 0x96, 0x08, deltaStatusRef, &readded.evidence.Status)
	mismatchedDelta := readded
	mismatchedDelta.ref.RootHash[31] ^= 1
	for _, test := range []struct {
		name     string
		delta    referencedDelta
		expected error
	}{
		{"foreign signed member ID", foreign, ErrCredentialReference},
		{"revoked delta", revokedDelta, ErrDeltaRevoked},
		{"invalid delta receipt", mismatchedDelta, ErrLoggedReceipt},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := policy.verifyEvidence(member, ref, path, []referencedDelta{test.delta}, []FederatedEvidence{group},
				[]transparency.CheckpointReference{ref}, loggedMemberTime)
			if !errors.Is(err, test.expected) || got.Claim != nil {
				t.Fatalf("expected delta denial %v, got %v", test.expected, err)
			}
		})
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
			result, err := policy.verifyEvidence(member, ref, path, nil, test.groups, test.refs, loggedMemberTime)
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
	deltaStatus := StatusReference{URL: "https://b.example/delta-status/0.cbor", Index: 3}
	deltaWire, _ := signedDeltaEnvelope(t, CapabilityDeltaClaim{
		ID: [16]byte{3}, MemberID: claim.ID, Issuer: memberIssuer,
		Added: []string{"audit.read"}, Removed: []string{"mesh.bootstrap"},
		ValidFrom: loggedMemberTime - 500, ValidUntil: loggedMemberTime + 500, Status: deltaStatus,
	}, 0x92)
	deltaLeaf := prepareFixtureLeaf(t, deltaWire, "capability-delta", issuer, logID)
	left := sha256.Sum256(append(append([]byte{1}, linkLeaf.hash[:]...), memberLeaf.hash[:]...))
	root := sha256.Sum256(append(append([]byte{1}, left[:]...), deltaLeaf.hash[:]...))
	checkpoint := signFixtureCheckpoint(t, fixture, 3, root).Receipt()

	linkStatus := StatusReference{URL: "https://a.example/status/0.cbor", Index: 2}
	link := LoggedDelegation{
		Wire:   linkLeaf.encode(logID, 0, 3, root, [][32]byte{memberLeaf.hash, deltaLeaf.hash}),
		Status: signedStatusObservation(t, anchorDID, 0x91, 0, linkStatus, nil), Checkpoint: checkpoint,
	}
	member := FederatedEvidence{
		Wire:   memberLeaf.encode(logID, 1, 3, root, [][32]byte{linkLeaf.hash, deltaLeaf.hash}),
		Status: signedStatusObservation(t, memberIssuer, 0x92, 0, claim.Status, nil), Checkpoint: checkpoint,
	}
	delta := FederatedEvidence{
		Wire:   deltaLeaf.encode(logID, 2, 3, root, [][32]byte{left}),
		Status: signedStatusObservation(t, memberIssuer, 0x92, 0, deltaStatus, nil), Checkpoint: checkpoint,
	}
	policy := FederatedMemberPolicy{Anchor: anchorDID, Roots: map[string]KeySet{anchorDID: anchor}, LogID: logID}
	got, err := policy.Verify(member, []LoggedDelegation{link}, []FederatedEvidence{delta}, nil, loggedMemberTime)
	if err != nil || got.Claim.Thumbprint != claim.Thumbprint || !slices.Equal(got.Capabilities, []string{"mesh.peer"}) {
		t.Fatalf("expected delegated member with a capped delta under the signed checkpoint: %v", err)
	}
}

func fixtureDeltas(t *testing.T, memberID [16]byte, logID [32]byte) (referencedDelta, referencedDelta) {
	t.Helper()
	scopeRef := StatusReference{URL: "https://d.example/delta-status/0.cbor", Index: 3}
	remove := CapabilityDeltaClaim{
		ID: [16]byte{1}, MemberID: memberID, Issuer: loggedMemberIssuer,
		Removed: []string{"mesh.peer"}, ValidFrom: loggedMemberTime - 500,
		ValidUntil: loggedMemberTime + 500, Status: scopeRef,
	}
	add := CapabilityDeltaClaim{
		ID: [16]byte{2}, MemberID: memberID, Issuer: loggedMemberIssuer,
		Added: []string{"mesh.peer", "mesh.bootstrap", "audit.read"}, ValidFrom: loggedMemberTime - 200,
		ValidUntil: loggedMemberTime + 500, Status: scopeRef,
	}
	add.Status.Index++
	return fixtureSignedDelta(t, remove, logID), fixtureSignedDelta(t, add, logID)
}

func fixtureSignedDelta(t *testing.T, claim CapabilityDeltaClaim, logID [32]byte) referencedDelta {
	t.Helper()
	envelope, keys := signedDeltaEnvelope(t, claim, 0x96)
	wire, root := logSingleLeaf(t, envelope, "capability-delta", keys, logID)
	status := signedStatusObservation(t, claim.Issuer, 0x96, 0, claim.Status, nil)
	return referencedDelta{FederatedEvidence{Wire: wire, Status: status}, transparency.CheckpointReference{TreeSize: 1, RootHash: root}}
}

func signedDeltaEnvelope(t *testing.T, claim CapabilityDeltaClaim, seed byte) ([]byte, KeySet) {
	t.Helper()
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	ed, ml, keys := fixtureKeys(t, seed)
	signed, err := cose.Sign(cose.Hybrid44, payload, "capability-delta", nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return envelope, keys

}
