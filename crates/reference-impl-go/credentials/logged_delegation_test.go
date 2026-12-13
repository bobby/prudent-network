package credentials

import (
	"errors"
	"slices"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

func TestLockedLoggedDelegations(t *testing.T) {
	presentation := lockedPresentation(t)
	if len(presentation.Chain) != 3 {
		t.Fatalf("expected the locked three-link path, got %d links", len(presentation.Chain))
	}
	checkpoint := lockedCarrierCheckpoint(t)
	references := []transparency.CheckpointReference{checkpoint, checkpoint, checkpoint}
	sites := []string{"did:web:a.example", "did:web:b.example", "did:web:c.example", "did:web:d.example"}
	seeds := []byte{0x91, 0x92, 0x93}
	refs := []StatusReference{
		{URL: "https://a.example/status/0.cbor", Index: 2},
		{URL: "https://b.example/status/0.cbor", Index: 2},
		{URL: "https://c.example/status/0.cbor", Index: 2},
	}
	links := lockedDelegationLinks(t, presentation, sites, seeds, refs)
	logID := repeatedBytes32(0x97)
	_, _, anchor := fixtureKeys(t, seeds[0])
	_, _, tail := fixtureKeys(t, 0x96)
	result, err := verifyDelegationLinks(links, references, sites[0], anchor, logID, loggedMemberTime)
	if err != nil || !slices.Equal(result.Sites, sites) || result.TailKeys != tail ||
		len(result.Capabilities) != 2 || !slices.Contains(result.Capabilities, "mesh.bootstrap") ||
		!slices.Contains(result.Capabilities, "mesh.peer") {
		t.Fatalf("expected authentic ordered path, tail keys, and scope ceiling: %v", err)
	}
	if _, err := VerifyLoggedDelegation(links, sites[0], anchor, logID, loggedMemberTime); !errors.Is(err, ErrLoggedReceipt) {
		t.Fatalf("expected denial without an authenticated checkpoint, got %v", err)
	}

	revoked := slices.Clone(links)
	revoked[1].Status = signedStatusObservation(t, sites[1], seeds[1], 0x20, refs[1], &links[1].Status)
	if _, err := verifyDelegationLinks(revoked, references, sites[0], anchor, logID, loggedMemberTime); !errors.Is(err, ErrDelegationRevoked) {
		t.Fatalf("expected revocation of middle link, got %v", err)
	}

	mismatched := slices.Clone(references)
	mismatched[1].RootHash[31] ^= 1
	if _, err := verifyDelegationLinks(links, mismatched, sites[0], anchor, logID, loggedMemberTime); !errors.Is(err, ErrLoggedReceipt) {
		t.Fatalf("expected distinct receipt check for middle link, got %v", err)
	}

	reordered := slices.Clone(links)
	reordered[1], reordered[2] = reordered[2], reordered[1]
	if _, err := verifyDelegationLinks(reordered, references, sites[0], anchor, logID, loggedMemberTime); !errors.Is(err, ErrIssuer) {
		t.Fatalf("expected issuer continuity check, got %v", err)
	}
}

func TestDelegationWithAuthenticatedCheckpoint(t *testing.T) {
	const issuer = "did:web:a.example"
	presentation := lockedPresentation(t)
	if len(presentation.Chain) == 0 {
		t.Fatal("locked carrier has no delegation")
	}
	logged, err := decodeLoggedHybrid44(presentation.Chain[0], maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	_, _, anchor := fixtureKeys(t, 0x91)
	_, _, next := fixtureKeys(t, 0x92)
	wire, checkpoint := bundleWithAuthenticatedCheckpoint(t, logged.wire, "x-site-trust", anchor)
	reference := StatusReference{URL: "https://a.example/status/0.cbor", Index: 2}
	status := signedStatusObservation(t, issuer, 0x91, 0, reference, nil)
	link := LoggedDelegation{Wire: wire, Status: status, Checkpoint: checkpoint.Receipt()}
	result, err := VerifyLoggedDelegation([]LoggedDelegation{link}, issuer, anchor, checkpoint.Floor().LogID, loggedMemberTime)
	if err != nil || result.TailKeys != next || !slices.Equal(result.Sites, []string{issuer, "did:web:b.example"}) {
		t.Fatalf("one-hop delegation with a trusted checkpoint failed: %v", err)
	}
}

func lockedDelegationLinks(t *testing.T, presentation Presentation, sites []string, seeds []byte, refs []StatusReference) []LoggedDelegation {
	t.Helper()
	var links []LoggedDelegation
	for i, wire := range presentation.Chain {
		status := signedStatusObservation(t, sites[i], seeds[i], 0, refs[i], nil)
		links = append(links, LoggedDelegation{Wire: wire, Status: status})
	}
	return links
}
