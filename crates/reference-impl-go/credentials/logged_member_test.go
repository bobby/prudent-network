package credentials

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
)

const loggedMemberTime = 1_750_000_000_000
const loggedMemberIssuer = "did:web:d.example"

func lockedPresentation(t *testing.T) Presentation {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join(carrierCorpus, "positive", "vc-presentation-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := DecodePresentation(wire)
	if err != nil {
		t.Fatal(err)
	}
	return presentation
}

func lockedCarrierCheckpoint(t *testing.T) transparency.CheckpointReference {
	t.Helper()
	// Pin the synthetic Rust generator's six-leaf checkpoint independently
	// of the bundle under test.
	root, err := hex.DecodeString("a2e39ff82076cdf6758922ded22135238472f6e556570e6c0677a28ee0a5d08f")
	if err != nil {
		t.Fatal(err)
	}
	return transparency.CheckpointReference{TreeSize: 6, RootHash: [32]byte(root)}
}

func TestLockedLoggedMember(t *testing.T) {
	wire := lockedPresentation(t).Member
	logID := repeatedBytes32(0x97)
	checkpoint := lockedCarrierCheckpoint(t)
	ed, ml, issuer := fixtureKeys(t, 0x96)
	_, _, subject := fixtureKeys(t, 0x94)
	claim, err := verifyLoggedMember(wire, loggedMemberIssuer, issuer, logID, checkpoint, loggedMemberTime)
	if err != nil || claim.Thumbprint != subject.Thumbprint() {
		t.Fatalf("verify Rust member receipt: %v", err)
	}

	logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	claim.ValidUntil++
	changedPayload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	reissued, err := cose.Sign(cose.Hybrid44, changedPayload, "member-vc", nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	reissuedWire, err := reissued.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMember(reissuedWire, loggedMemberIssuer, issuer.Ed25519[:], issuer.MLDSA[:], loggedMemberTime); err != nil {
		t.Fatalf("replacement claim must be independently authentic: %v", err)
	}
	wrongIssuerBinding := issuer
	wrongIssuerBinding.X25519[0] ^= 1
	if len(logged.path) == 0 {
		t.Fatal("the six-leaf witness must exercise a nonempty proof path")
	}
	badSibling := logged.path[0]
	badSibling[0] ^= 1
	for _, test := range []struct {
		name      string
		wire      []byte
		issuer    KeySet
		logID     [32]byte
		reference transparency.CheckpointReference
	}{
		{"same ID and new signed claims", bytes.Replace(wire, logged.wire, reissuedWire, 1), issuer, logID, checkpoint},
		{"different issuer KEM key", wire, wrongIssuerBinding, logID, checkpoint},
		{"wrong inclusion sibling", bytes.Replace(wire, logged.path[0][:], badSibling[:], 1), issuer, logID, checkpoint},
		{"different log", wire, issuer, repeatedBytes32(0x01), checkpoint},
		{"different tree size", wire, issuer, logID, transparency.CheckpointReference{TreeSize: 7, RootHash: checkpoint.RootHash}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := verifyLoggedMember(test.wire, loggedMemberIssuer, test.issuer, test.logID, test.reference, loggedMemberTime); !errors.Is(err, ErrLoggedReceipt) {
				t.Fatalf("expected receipt rejection, got %v", err)
			}
		})
	}
}

func memberWithAuthenticatedCheckpoint(t *testing.T) ([]byte, transparency.TrustedCheckpoint) {
	t.Helper()
	logged, err := decodeLoggedHybrid44(lockedPresentation(t).Member, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	_, _, issuer := fixtureKeys(t, 0x96)
	return bundleWithAuthenticatedCheckpoint(t, logged.wire, "member-vc", issuer)
}

func bundleWithAuthenticatedCheckpoint(t *testing.T, envelope []byte, purpose string, issuer KeySet) ([]byte, transparency.TrustedCheckpoint) {
	t.Helper()
	fixture := signedRootTransitionCheckpoint(t)
	logID := fixture.pin.LogID()
	wire, root := logSingleLeaf(t, envelope, purpose, issuer, logID)
	return wire, signFixtureCheckpoint(t, fixture, 1, root)
}

func signFixtureCheckpoint(t *testing.T, fixture rootCheckpointFixture, size uint64, root [32]byte) transparency.TrustedCheckpoint {
	t.Helper()
	floor := transparency.CheckpointFloor{
		Origin: fixture.floor.Origin, LogID: fixture.pin.LogID(), RootHash: root,
		TreeSize: size, ObservedAtSeconds: loggedMemberTime/1000 - 60,
	}
	text := fmt.Sprintf("%s\n%d\n%s\n", floor.Origin, size, base64.StdEncoding.EncodeToString(root[:]))
	signed, err := note.Sign(&note.Note{Text: text}, fixture.signer)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := fixture.pin.Restore(signed, floor)
	if err != nil {
		t.Fatal(err)
	}
	return checkpoint
}

func logSingleLeaf(t *testing.T, envelope []byte, purpose string, issuer KeySet, logID [32]byte) ([]byte, [32]byte) {
	t.Helper()
	leaf := prepareFixtureLeaf(t, envelope, purpose, issuer, logID)
	return leaf.encode(logID, 0, 1, leaf.hash, nil), leaf.hash
}

type fixtureLogLeaf struct {
	envelope []byte
	opening  [32]byte
	anchor   transparency.Anchor
	hash     [32]byte
}

func prepareFixtureLeaf(t *testing.T, envelope []byte, purpose string, issuer KeySet, logID [32]byte) fixtureLogLeaf {
	t.Helper()
	context, err := cose.ExternalAAD(purpose, nil)
	if err != nil {
		t.Fatal(err)
	}
	opening := repeatedBytes32(0x49)
	digest, err := transparency.Digest(context, issuer.Thumbprint(), logID, opening, envelope)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := transparency.Sign(digest, repeatedBytes32(0x51))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := anchor.Entry(digest)
	if err != nil {
		t.Fatal(err)
	}
	return fixtureLogLeaf{envelope, opening, anchor, transparency.Leaf(entry)}
}

func (leaf fixtureLogLeaf) encode(logID [32]byte, index, size uint64, root [32]byte, path [][32]byte) []byte {
	wire := appendBytes([]byte{0xa4, 0, 1, 1}, leaf.envelope)
	wire = appendBytes(append(wire, 2), leaf.opening[:])
	wire = appendBytes(append(wire, 3, 0xa3, 0, 1, 1, 0xa3, 0, 1, 1), leaf.anchor.Public[:])
	wire = appendBytes(append(wire, 2), leaf.anchor.Signature[:])
	wire = appendBytes(append(wire, 2, 0xa5, 0, 1, 1), logID[:])
	wire = appendHead(append(wire, 2), 0, index)
	wire = appendHead(append(wire, 3), 4, uint64(len(path)))
	for _, sibling := range path {
		wire = appendBytes(wire, sibling[:])
	}
	wire = appendHead(append(wire, 4, 0xa3, 0, 1, 1), 0, size)
	return appendBytes(append(wire, 2), root[:])
}

func TestLoggedMemberWithAuthenticatedCheckpoint(t *testing.T) {
	wire, checkpoint := memberWithAuthenticatedCheckpoint(t)
	_, _, issuer := fixtureKeys(t, 0x96)
	logID := checkpoint.Floor().LogID
	if _, err := VerifyLoggedMember(wire, loggedMemberIssuer, issuer, logID, checkpoint.Receipt(), loggedMemberTime); err != nil {
		t.Fatalf("member with authenticated checkpoint failed: %v", err)
	}
	for _, test := range []struct {
		name    string
		receipt transparency.CheckpointReceipt
		logID   [32]byte
		now     uint64
	}{
		{"missing checkpoint", transparency.CheckpointReceipt{}, logID, loggedMemberTime},
		{"wrong configured log", checkpoint.Receipt(), repeatedBytes32(1), loggedMemberTime},
		{"clock before observation", checkpoint.Receipt(), logID, loggedMemberTime - 61_000},
		{"stale checkpoint", checkpoint.Receipt(), logID, loggedMemberTime + 86_340_000},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := VerifyLoggedMember(wire, loggedMemberIssuer, issuer, test.logID, test.receipt, test.now); !errors.Is(err, ErrLoggedReceipt) {
				t.Fatalf("expected checkpoint denial, got %v", err)
			}
		})
	}
}
