package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
)

const rootTransitionFixture = "../../../spec/vectors/site-root-transition"
const rootCutoverMS = 1_700_000_010_000

func repeatedBytes32(value byte) [32]byte {
	return [32]byte(bytes.Repeat([]byte{value}, 32))
}

func readRootTransitionFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(rootTransitionFixture, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSiteRootTransitionClaimByteEquality(t *testing.T) {
	for kind, name := range []string{"scheduled", "recovery"} {
		t.Run(name, func(t *testing.T) {
			claim := SiteRootTransition{
				Issuer: "did:web:site-a.example", Scope: repeatedBytes32(0x21),
				PriorEpoch: 4, PriorEvent: repeatedBytes32(0x22), SuccessorEpoch: 5,
				Successor: KeySet{
					Ed25519: repeatedBytes32(0x31),
					MLDSA:   [1312]byte(bytes.Repeat([]byte{0x32}, 1312)),
					X25519:  repeatedBytes32(0x33),
					MLKEM:   [1184]byte(bytes.Repeat([]byte{0x34}, 1184)),
				},
				PolicyID: repeatedBytes32(0x23), Kind: uint64(kind + 1),
				CutoverMS: 1_700_000_000_000, ValidUntilMS: 1_700_000_060_000,
			}
			payload, err := claim.Encode()
			if err != nil || !bytes.Equal(payload, readRootTransitionFixture(t, name+".cbor")) {
				t.Fatalf("Go claim differs from the locked fixture: %v", err)
			}
			parsed, err := DecodeSiteRootTransition(payload)
			if err != nil || parsed != claim {
				t.Fatalf("Go claim did not round trip: %v", err)
			}
			digest := rootEvent(payload)
			if hex.EncodeToString(digest[:]) != strings.TrimSpace(string(readRootTransitionFixture(t, name+".sha256"))) {
				t.Fatal("event ID differs from the locked fixture")
			}
		})
	}
}

func signRootFixture(t *testing.T, payload []byte, purpose string, scope [32]byte,
	ed ed25519.PrivateKey, ml *mldsa.PrivateKey) []byte {
	t.Helper()
	signed, err := cose.Sign(cose.Hybrid44, payload, purpose, scope[:], ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := signed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// Produce the signed artifact, detached commitment and checkpoint from the
// same public inputs as Rust. The checkpoint is supplied to the verifier
// from this independent calculation, never read from the test bundle.
func produceRootTransition(t *testing.T, kind uint64, logID [32]byte) (SiteRootProofs, SiteRootAuthority, rootCheckpointReference) {
	t.Helper()
	priorEd, priorML, prior := fixtureKeys(t, 1)
	successorEd, successorML, successor := fixtureKeys(t, 2)
	firstEd, firstML, first := fixtureKeys(t, 3)
	secondEd, secondML, second := fixtureKeys(t, 4)
	state := SiteRootAuthority{
		Issuer: "did:web:site.example", Scope: repeatedBytes32(17),
		PriorEvent: repeatedBytes32(18), Epoch: 4, LogID: logID,
		Root: prior, RecoveryKeys: []KeySet{first, second}, Threshold: 2,
	}
	policy, err := state.recoveryPolicyID(successor)
	if err != nil {
		t.Fatal(err)
	}
	claim := SiteRootTransition{
		Issuer: state.Issuer, Scope: state.Scope, PriorEpoch: state.Epoch,
		PriorEvent: state.PriorEvent, SuccessorEpoch: 5,
		Successor: successor, PolicyID: policy, Kind: kind,
		CutoverMS: rootCutoverMS, ValidUntilMS: rootCutoverMS + 90_000,
	}
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	signed := signRootFixture(t, payload, "site-root-successor", state.Scope, successorEd, successorML)
	opening := repeatedBytes32(0x71)
	context, err := cose.ExternalAAD("site-root-successor", state.Scope[:])
	if err != nil {
		t.Fatal(err)
	}
	digest, err := transparency.Digest(context, successor.Thumbprint(), state.LogID, opening, signed)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := transparency.Sign(digest, repeatedBytes32(0x72))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := anchor.Entry(digest)
	if err != nil {
		t.Fatal(err)
	}
	root := transparency.Leaf(entry)
	receipt := appendBytes([]byte{0xa4, 0, 1, 1}, signed)
	receipt = appendBytes(append(receipt, 2), opening[:])
	receipt = appendBytes(append(receipt, 3, 0xa3, 0, 1, 1, 0xa3, 0, 1, 1), anchor.Public[:])
	receipt = appendBytes(append(receipt, 2), anchor.Signature[:])
	receipt = appendBytes(append(receipt, 2, 0xa5, 0, 1, 1), state.LogID[:])
	receipt = appendBytes(append(receipt, 2, 0, 3, 0x80, 4, 0xa3, 0, 1, 1, 1, 2), root[:])
	checkpoint := rootCheckpointReference{
		LogID: state.LogID, RootHash: root, TreeSize: 1,
	}
	event := rootEvent(payload)
	approval := appendBytes(nil, event[:])
	proofs := SiteRootProofs{
		Successor: receipt,
		Recovery: []SiteRootApproval{
			{1, signRootFixture(t, approval, "site-root-recovery", state.Scope, firstEd, firstML)},
			{2, signRootFixture(t, approval, "site-root-recovery", state.Scope, secondEd, secondML)},
		},
	}
	if kind == scheduledRootTransition {
		proofs.Predecessor = signRootFixture(t, approval, "site-root-predecessor", state.Scope, priorEd, priorML)
	}
	return proofs, state, checkpoint
}

func TestSiteRootTransitionProofBundleByteEquality(t *testing.T) {
	for index, name := range []string{"scheduled", "recovery"} {
		t.Run(name, func(t *testing.T) {
			proofs, authority, checkpoint := produceRootTransition(t, uint64(index+1), repeatedBytes32(19))
			expected := readRootTransitionFixture(t, "proofs/"+name+".cbor")
			encoded, err := proofs.Encode()
			if err != nil || !bytes.Equal(encoded, expected) {
				t.Fatalf("Go bundle differs from Rust fixture: produced %d bytes, wanted %d (%v)", len(encoded), len(expected), err)
			}
			claim, err := verifySiteRootProofs(expected, authority, checkpoint, rootCutoverMS)
			if err != nil || claim.SuccessorEpoch != 5 {
				t.Fatalf("Go did not verify the Rust proof bundle: %v", err)
			}
		})
	}
}

func TestSiteRootTransitionProofBundleRejectsPolicyAndWireSubstitution(t *testing.T) {
	proofs, authority, checkpoint := produceRootTransition(t, scheduledRootTransition, repeatedBytes32(19))
	expected := readRootTransitionFixture(t, "proofs/scheduled.cbor")
	badScope := authority
	badScope.Scope[0] ^= 1
	badHead := checkpoint
	badHead.RootHash[0] ^= 1
	mutations := []struct {
		name       string
		wire       []byte
		authority  SiteRootAuthority
		checkpoint rootCheckpointReference
		now        uint64
	}{
		{"scope", expected, badScope, checkpoint, rootCutoverMS},
		{"checkpoint", expected, authority, badHead, rootCutoverMS},
		{"before-cutover", expected, authority, checkpoint, rootCutoverMS - 1},
		{"expired", expected, authority, checkpoint, rootCutoverMS + 90_000},
		{"truncated", expected[:len(expected)-1], authority, checkpoint, rootCutoverMS},
		{"noncanonical", append([]byte{0xb8, 4}, expected[1:]...), authority, checkpoint, rootCutoverMS},
		{"oversize", make([]byte, maxRootTransitionBundle+1), authority, checkpoint, rootCutoverMS},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			if _, err := verifySiteRootProofs(test.wire, test.authority, test.checkpoint, test.now); err == nil {
				t.Fatal("invalid transition was authorized")
			}
		})
	}

	// Keep CBOR shape and payload intact while independently corrupting each
	// signature leg. The wire codec may decode them; the verifier must fail.
	for _, key := range []string{"Ed25519", "ML-DSA"} {
		t.Run(key, func(t *testing.T) {
			approval, err := decodeRootApproval(bytes.Clone(proofs.Recovery[0].Envelope))
			if err != nil {
				t.Fatal(err)
			}
			if key == "Ed25519" {
				approval.EdSignature[0] ^= 1
			} else {
				approval.MLSignature[0] ^= 1
			}
			wire, err := approval.Encode()
			if err != nil {
				t.Fatal(err)
			}
			changed := proofs
			changed.Recovery = append([]SiteRootApproval(nil), proofs.Recovery...)
			changed.Recovery[0].Envelope = wire
			encoded, err := changed.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifySiteRootProofs(encoded, authority, checkpoint, rootCutoverMS); err == nil {
				t.Fatal("invalid recovery signature was authorized")
			}
		})
	}

	badOpening := proofs
	badOpening.Successor = bytes.Clone(proofs.Successor)
	opening := repeatedBytes32(0x71)
	index := bytes.Index(badOpening.Successor, opening[:])
	if index < 0 {
		t.Fatal("synthetic receipt lacks the known opening")
	}
	badOpening.Successor[index] ^= 1
	encoded, err := badOpening.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifySiteRootProofs(encoded, authority, checkpoint, rootCutoverMS); err == nil {
		t.Fatal("a changed private opening authenticated against an old checkpoint")
	}

	duplicate := proofs
	duplicate.Recovery = []SiteRootApproval{proofs.Recovery[0], proofs.Recovery[0]}
	if _, err := duplicate.Encode(); err == nil {
		t.Fatal("repeated approver was accepted")
	}
}

func TestRootTransitionNonemptyInclusionPaths(t *testing.T) {
	left, middle, right := repeatedBytes32(0x61), repeatedBytes32(0x62), repeatedBytes32(0x63)
	leftSubtree := sha256.Sum256(append(append([]byte{1}, left[:]...), middle[:]...))
	trusted := sha256.Sum256(append(append([]byte{1}, leftSubtree[:]...), right[:]...))
	for _, test := range []struct {
		index uint64
		leaf  [32]byte
		path  [][32]byte
		valid bool
	}{
		{0, left, [][32]byte{middle, right}, true},
		{1, middle, [][32]byte{left, right}, true},
		{2, right, [][32]byte{leftSubtree}, true},
		{2, right, [][32]byte{leftSubtree, middle}, false},
		{0, left, [][32]byte{middle}, false},
		{0, left, [][32]byte{right, middle}, false},
		{3, right, nil, false},
	} {
		root, shaped := inclusionRoot(test.leaf, test.index, 3, test.path)
		if verified := shaped && root == trusted; verified != test.valid {
			t.Fatalf("wrong proof result for leaf %d and %d siblings", test.index, len(test.path))
		}
	}
}

type rootCheckpointFixture struct {
	bundle    []byte
	authority SiteRootAuthority
	pin       transparency.CheckpointPin
	floor     transparency.CheckpointFloor
	signed    []byte
	signer    note.Signer
}

func signedRootTransitionCheckpoint(t *testing.T) rootCheckpointFixture {
	t.Helper()
	const origin = "community.example/root-log"
	const name = "community.example/root-log-key"
	seed := bytes.Repeat([]byte{0x74}, ed25519.SeedSize)
	verifier, err := note.NewEd25519VerifierKey(name, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(origin, verifier)
	if err != nil {
		t.Fatal(err)
	}
	proofs, authority, checkpoint := produceRootTransition(t, recoveryRootTransition, pin.LogID())
	authority.LogOrigin = origin
	parts := strings.SplitN(verifier, "+", 3)
	signer, err := note.NewSigner(fmt.Sprintf("PRIVATE+KEY+%s+%s+%s", name, parts[1],
		base64.StdEncoding.EncodeToString(append([]byte{1}, seed...))))
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("%s\n%d\n%s\n", origin, checkpoint.TreeSize, base64.StdEncoding.EncodeToString(checkpoint.RootHash[:]))
	signed, err := note.Sign(&note.Note{Text: text}, signer)
	if err != nil {
		t.Fatal(err)
	}
	floor := transparency.CheckpointFloor{Origin: origin, LogID: pin.LogID(), RootHash: checkpoint.RootHash,
		TreeSize: checkpoint.TreeSize, ObservedAtSeconds: rootCutoverMS / 1000}
	wire, err := proofs.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return rootCheckpointFixture{wire, authority, pin, floor, signed, signer}
}

func TestSiteRootProofsUseAnAuthenticatedLogObservation(t *testing.T) {
	fixture := signedRootTransitionCheckpoint(t)
	wire, authority := fixture.bundle, fixture.authority
	trusted, err := fixture.pin.Restore(fixture.signed, fixture.floor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySiteRootProofs(wire, authority, trusted, rootCutoverMS); err != nil {
		t.Fatalf("a transition anchored to a signed checkpoint failed: %v", err)
	}
	if _, err := VerifySiteRootProofs(wire, authority, transparency.TrustedCheckpoint{}, rootCutoverMS); err == nil {
		t.Fatal("a transition without a trusted checkpoint was accepted")
	}
	authority.LogOrigin = "other.example/log"
	if _, err := VerifySiteRootProofs(wire, authority, trusted, rootCutoverMS); err == nil {
		t.Fatal("a transition anchored to a different log origin was accepted")
	}
}
