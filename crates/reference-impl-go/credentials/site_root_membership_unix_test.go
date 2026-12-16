//go:build linux || darwin

package credentials

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
)

const cutoverFixtureOrigin = "site.example/admission-cutover"

func TestSiteRootCutoverMembershipCorpus(t *testing.T) {
	read := func(name string) []byte {
		return readRootTransitionFixture(t, filepath.Join("active-root", name))
	}
	// The log uses a direct Ed25519 seed and is independent of the Site keyset.
	logSeed := repeatedBytes32(0x71)
	public := ed25519.NewKeyFromSeed(logSeed[:]).Public().(ed25519.PublicKey)
	key, err := note.NewEd25519VerifierKey(cutoverFixtureOrigin, public)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(cutoverFixtureOrigin, key)
	if err != nil {
		t.Fatal(err)
	}
	_, authority, _ := produceRootTransition(t, scheduledRootTransition, pin.LogID())
	authority.LogOrigin = cutoverFixtureOrigin
	wire := read("transition.cbor")
	ref, err := SiteRootReceiptReference(wire)
	if err != nil {
		t.Fatal(err)
	}
	floor := transparency.CheckpointFloor{
		Origin: cutoverFixtureOrigin, LogID: pin.LogID(), TreeSize: ref.TreeSize,
		RootHash: ref.RootHash, ObservedAtSeconds: rootCutoverMS / 1000,
	}
	directory := privateRootMembershipDirectory(t)
	if err := transparency.InitializeCheckpointStore(directory, pin, read("checkpoint.note"), floor); err != nil {
		t.Fatal(err)
	}
	checkpoints, err := transparency.OpenCheckpointStore(directory, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer checkpoints.Close()
	genesis, err := InitializeSiteRootLineage(directory, authority)
	if err != nil {
		t.Fatal(err)
	}
	lineage, err := OpenSiteRootLineage(directory, authority, genesis)
	if err != nil {
		t.Fatal(err)
	}
	defer lineage.Close()
	backup := privateRootMembershipDirectory(t)
	if _, err := InitializeSiteRootLineage(backup, authority); err != nil {
		t.Fatal(err)
	}

	_, _, successor := fixtureKeys(t, 2)
	statusBefore, beforeFloor := openRootMembershipStatus(t, read, "before", authority.Issuer, authority.Root.Ed25519)
	statusAfter, afterFloor := openRootMembershipStatus(t, read, "after", authority.Issuer, successor.Ed25519)
	receipts := func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
		return checkpoints.Receipt(floor, ref)
	}
	oldSources := statusBefore.MembershipSources(beforeFloor, receipts)
	newSources := statusAfter.MembershipSources(afterFloor, receipts)
	current, err := NewMembershipVerifierFromSiteRootLineage(lineage, genesis, statusBefore)
	if err != nil {
		t.Fatal(err)
	}
	current, err = current.WithAdmissionAudience(repeatedBytes32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	oldMember := cutoverPresentation(t, read("member-before.cbor"), nil)
	newMember := cutoverPresentation(t, read("member-after.cbor"), nil)
	partner := read("member-partner.cbor")
	oldLink := cutoverPresentation(t, partner, read("link-before.cbor"))
	newLink := cutoverPresentation(t, partner, read("link-after.cbor"))

	assertAllowed := func(v *MembershipVerifier, wire []byte, sources MembershipSources) VerifiedMembership {
		t.Helper()
		member, err := v.Verify(wire, nil, sources, rootCutoverMS)
		if err != nil || !slices.Equal(member.Scopes, []string{"mesh.peer"}) ||
			member.ValidUntilMS != rootCutoverMS+90_000 {
			t.Fatalf("expected peer authority through the signed deadline: %+v, %v", member.Scopes, err)
		}
		return member
	}
	assertDenied := func(v *MembershipVerifier, wire []byte, sources MembershipSources) {
		t.Helper()
		if member, err := v.Verify(wire, nil, sources, rootCutoverMS); err == nil || len(member.Scopes) != 0 {
			t.Fatalf("unexpected membership authority: %+v, %v", member.Scopes, err)
		}
	}
	// Merely publishing credentials under the successor cannot replace the
	// active root if the relying party has not been given a transition.
	earlier := assertAllowed(current, oldMember, oldSources)
	assertAllowed(current, oldLink, oldSources)
	assertDenied(current, newMember, newSources)
	assertDenied(current, newLink, newSources)
	originalRAC := runCutoverRAC(t, read, "before", 1, current, oldMember, oldSources, earlier)
	bounds := func(upper uint64) func() (roughtime.Interval, error) {
		return func() (roughtime.Interval, error) {
			return roughtime.Interval{EarliestMS: rootCutoverMS, LatestMS: upper}, nil
		}
	}
	if live, err := current.VerifyReaffirmationLivenessWithTime(originalRAC, earlier, authority.Issuer, statusBefore, beforeFloor, bounds(rootCutoverMS+1)); err != nil || live.ValidUntilMS != rootCutoverMS+90_000 {
		t.Fatalf("retained RAC during outage: %v, %v", live.ValidUntilMS, err)
	}
	if live, err := current.VerifyReaffirmationLivenessWithTime(originalRAC, earlier, authority.Issuer, statusBefore, beforeFloor, bounds(rootCutoverMS+90_000)); !errors.Is(err, ErrTime) || live.ValidUntilMS != 0 {
		t.Fatalf("RAC accepted uncertainty crossing expiry: %v", err)
	}

	_, _, err = lineage.VerifyAndCommit(genesis, nil, checkpoints, floor, commitTime(rootCutoverMS))
	if err == nil {
		t.Fatal("a withheld transition unexpectedly committed")
	}
	assertAllowed(current, oldMember, oldSources)

	var head SiteRootLineageFloor
	inFlight := oldSources
	inFlight.status = func(issuer string, ref StatusReference, nowMS uint64) (StatusObservation, error) {
		observation, err := oldSources.status(issuer, ref, nowMS)
		if err != nil {
			return StatusObservation{}, err
		}
		outcome, committed, err := lineage.VerifyAndCommit(genesis, wire, checkpoints, floor, commitTime(rootCutoverMS))
		if err != nil || outcome != SiteRootAccepted {
			t.Fatalf("commit during membership verification returned %v, %v", outcome, err)
		}
		head = committed
		return observation, nil
	}
	if member, err := current.Verify(oldMember, nil, inFlight, rootCutoverMS); !errors.Is(err, ErrSiteRootContinuity) || len(member.Scopes) != 0 {
		t.Fatalf("in-flight verification crossed the cutover: %+v, %v", member.Scopes, err)
	}
	if _, err := current.Verify(oldMember, nil, oldSources, rootCutoverMS); !errors.Is(err, ErrSiteRootContinuity) {
		t.Fatalf("old verifier returned %v", err)
	}
	if err := earlier.CheckTime(rootCutoverMS); !errors.Is(err, ErrSiteRootContinuity) {
		t.Fatalf("old membership remained usable: %v", err)
	}
	if _, err := current.VerifyReaffirmationLivenessWithTime(originalRAC, earlier, authority.Issuer, statusBefore, beforeFloor, bounds(rootCutoverMS+1)); !errors.Is(err, ErrSiteRootContinuity) {
		t.Fatalf("old RAC survived the cutover: %v", err)
	}
	if _, err := NewMembershipVerifierFromSiteRootLineage(lineage, head, statusBefore); !errors.Is(err, ErrStatusReference) {
		t.Fatalf("old status pin returned %v", err)
	}

	if stale, err := OpenSiteRootLineage(backup, authority, head); !errors.Is(err, ErrSiteRootContinuity) {
		if stale != nil {
			stale.Close()
		}
		t.Fatalf("restored predecessor under successor floor returned %v", err)
	}
	reopened, err := OpenSiteRootLineage(directory, authority, head)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	replacement, err := NewMembershipVerifierFromSiteRootLineage(reopened, head, statusAfter)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err = replacement.WithAdmissionAudience(repeatedBytes32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	rotatedMember := assertAllowed(replacement, newMember, newSources)
	assertAllowed(replacement, newLink, newSources)
	assertDenied(replacement, oldMember, newSources)
	assertDenied(replacement, oldLink, newSources)
	rotatedRAC := runCutoverRAC(t, read, "after", 2, replacement, newMember, newSources, rotatedMember)
	if _, err := replacement.VerifyReaffirmationLivenessWithTime(rotatedRAC, rotatedMember, authority.Issuer, statusAfter, afterFloor, bounds(rootCutoverMS+1)); err != nil {
		t.Fatalf("successor RAC refused: %v", err)
	}
	revokedFloor, err := statusAfter.Observe(afterFloor, read("status-revoked.cose"), authority.Issuer, rotatedMember.Member.Status, rootCutoverMS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replacement.VerifyReaffirmationLivenessWithTime(rotatedRAC, rotatedMember, authority.Issuer, statusAfter, revokedFloor, bounds(rootCutoverMS+1)); !errors.Is(err, ErrStatusKnownRevoked) {
		t.Fatalf("RAC survived a retained revocation: %v", err)
	}
}

func runCutoverRAC(t *testing.T, read func(string) []byte, phase string, seed byte, verifier *MembershipVerifier,
	presentation []byte, sources MembershipSources, member VerifiedMembership) []byte {
	t.Helper()
	siteKey, _, site := fixtureKeys(t, seed)
	memberKey, _, _ := fixtureKeys(t, 12)
	issuer, err := NewReaffirmationIssuerForAudience(member.Member.Issuer, site.Ed25519, 10, commitTime(rootCutoverMS), repeatedBytes32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(at uint64) (VerifiedMembership, error) {
		return verifier.Verify(presentation, nil, sources, at)
	}
	req := ReaffirmationRequest{MemberID: member.Member.ID, Digest: member.reaffirmation.digest,
		Thumbprint: member.Member.Thumbprint, MemberTimestamp: rootCutoverMS, TargetSite: member.Member.Issuer}
	request, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var nonce ReaffirmationNonce
	for i := range nonce.ID {
		nonce.ID[i], nonce.Nonce[i] = 0x24, 0x23
	}
	challenge, err := issuer.IssueChallenge(request, nonce, siteKey, verify)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePresentation(presentation)
	if err != nil {
		t.Fatal(err)
	}
	logged, err := decodeLoggedHybrid44(decoded.Member, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignReaffirmationProofForAudience(challenge, logged.wire, member.Member.Issuer, site.Ed25519, memberKey, rootCutoverMS, repeatedBytes32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	racID := [16]byte(bytes.Repeat([]byte{0x25}, 16))
	unavailable := sources
	unavailable.status = func(string, StatusReference, uint64) (StatusObservation, error) {
		return StatusObservation{}, ErrStatusHistoryMissing
	}
	if _, err := issuer.RedeemProof(proof, racID, siteKey, func(at uint64) (VerifiedMembership, error) {
		return verifier.Verify(presentation, nil, unavailable, at)
	}); !errors.Is(err, ErrStatusHistoryMissing) {
		t.Fatalf("proof without current status returned %v", err)
	}
	rac, err := issuer.RedeemProof(proof, racID, siteKey, verify)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.RedeemProof(proof, racID, siteKey, verify); !errors.Is(err, ErrReaffirmationUnavailable) {
		t.Fatalf("replayed proof returned %v", err)
	}
	for _, artifact := range []struct {
		name string
		wire []byte
	}{
		{"request", request}, {"challenge", challenge}, {"proof", proof}, {"rac", rac},
	} {
		if !bytes.Equal(artifact.wire, read(phase+"-"+artifact.name+".cbor")) {
			t.Fatalf("%s %s differs from Rust wire bytes", phase, artifact.name)
		}
	}
	return rac
}

func privateRootMembershipDirectory(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "protected")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func openRootMembershipStatus(t *testing.T, read func(string) []byte, phase, issuer string, local [32]byte) (*StatusHistory, StatusHistoryFloor) {
	t.Helper()
	const partnerDID = "did:web:partner.example"
	_, _, partner := fixtureKeys(t, 11)
	directory := privateRootMembershipDirectory(t)
	floor, err := InitializeStatusHistory(directory, repeatedBytes32(0x64))
	if err != nil {
		t.Fatal(err)
	}
	history, err := OpenStatusHistory(directory, map[string][32]byte{issuer: local, partnerDID: partner.Ed25519}, floor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { history.Close() })
	for _, publication := range []struct{ name, site, url string }{
		{"status-" + phase + ".cose", issuer, "https://site.example/status/0"},
		{"status-partner.cose", partnerDID, "https://partner.example/status/0"},
	} {
		floor, err = history.Observe(floor, read(publication.name), publication.site, StatusReference{URL: publication.url}, rootCutoverMS)
		if err != nil {
			t.Fatal(err)
		}
	}
	return history, floor
}

func cutoverPresentation(t *testing.T, member, link []byte) []byte {
	t.Helper()
	p := Presentation{Member: member}
	if len(link) != 0 {
		p.Chain = [][]byte{link}
	}
	wire, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
