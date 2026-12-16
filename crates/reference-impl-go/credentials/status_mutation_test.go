package credentials

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
)

func TestLockedLoggedStatusMutation(t *testing.T) {
	const corpus = "../../../spec/vectors/status-mutation/"
	const issuer = "did:web:issuer.example"
	const now uint64 = 1_750_000_000_000
	const origin = "rekor.example/status-mutation"
	read := func(name string) []byte {
		data, err := os.ReadFile(corpus + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	noteBytes := read("checkpoint.note")
	rust := read("logged.cbor")
	ed, _, keys := fixtureKeys(t, 0x69)
	claim := StatusMutationClaim{Sequence: 7, Index: 42, Revoked: true, TimestampMS: now}
	checkpointKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xe1}, ed25519.SeedSize))
	verifier, err := note.NewEd25519VerifierKey(origin, checkpointKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(origin, verifier)
	if err != nil {
		t.Fatal(err)
	}
	log := CredentialLogPin{ID: pin.LogID(), Origin: origin}
	sign := func(payload, binding []byte) []byte {
		envelope, err := cose.Sign(cose.Sign1, payload, statusMutationPurpose, binding, ed, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := envelope.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	catalogue := StatusCatalogueID(repeatedBytes32(0xC1))
	binding, err := catalogue.bind(issuer)
	if err != nil {
		t.Fatal(err)
	}
	item := loggedEnvelope{wire: sign(claim.Encode(), binding[:]), opening: repeatedBytes32(0x31), log: log.ID, size: 1}
	context, err := cose.ExternalAAD(statusMutationPurpose, binding[:])
	if err != nil {
		t.Fatal(err)
	}
	digest, err := transparency.Digest(context, keys.Thumbprint(), log.ID, item.opening, item.wire)
	if err != nil {
		t.Fatal(err)
	}
	item.anchor, err = transparency.Sign(digest, repeatedBytes32(0x32))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := item.anchor.Entry(digest)
	if err != nil {
		t.Fatal(err)
	}
	item.root = transparency.Leaf(entry)
	if !bytes.Equal(rust, loggedFixtureBytes(item)) {
		t.Fatal("independently generated bundle differs from Rust")
	}
	receiptAt := func(observedAt uint64) transparency.CheckpointReceipt {
		head, err := pin.Restore(noteBytes, transparency.CheckpointFloor{
			Origin: origin, LogID: log.ID, TreeSize: 1, RootHash: item.root, ObservedAtSeconds: observedAt / 1000,
		})
		if err != nil {
			t.Fatal(err)
		}
		return head.Receipt()
	}
	receipt := receiptAt(now)
	if actual, err := VerifyLoggedStatusMutation(rust, issuer, catalogue, keys, log, receipt, now); err != nil || actual != claim {
		t.Fatalf("verify locked mutation: %v", err)
	}
	last := now + maxStatusMutationAgeMS
	if _, err := VerifyLoggedStatusMutation(rust, issuer, catalogue, keys, log, receiptAt(last), last); err != nil {
		t.Fatalf("valid last-millisecond mutation: %v", err)
	}
	if _, err := VerifyLoggedStatusMutation(rust, issuer, catalogue, keys, log, receiptAt(last), last+1); !errors.Is(err, ErrTime) {
		t.Fatalf("expired mutation: %v", err)
	}
	if _, err := VerifyLoggedStatusMutation(rust, issuer, catalogue, keys, log, receipt, now-1); !errors.Is(err, ErrTime) {
		t.Fatalf("future mutation: %v", err)
	}
	if _, err := VerifyLoggedStatusMutation(rust, "did:web:other.example", catalogue, keys, log, receipt, now); err == nil {
		t.Fatal("accepted a different Site sharing the issuer keys")
	}
	if _, err := VerifyLoggedStatusMutation(rust, issuer, catalogue, keys, log, transparency.CheckpointReceipt{}, now); !errors.Is(err, ErrTime) {
		t.Fatalf("accepted missing checkpoint: %v", err)
	}
	otherCatalogue := catalogue
	otherCatalogue[31] ^= 1
	if _, err := VerifyLoggedStatusMutation(rust, issuer, otherCatalogue, keys, log, receipt, now); err == nil {
		t.Fatal("accepted a same-Site event from another catalogue")
	}
	otherBinding, err := otherCatalogue.bind(issuer)
	if err != nil {
		t.Fatal(err)
	}
	relabelled := item
	relabelled.wire = sign(claim.Encode(), otherBinding[:])
	if _, err := VerifyLoggedStatusMutation(loggedFixtureBytes(relabelled), issuer, otherCatalogue, keys, log, receipt, now); !errors.Is(err, ErrCredentialReceipt) {
		t.Fatalf("accepted a re-signed mutation with the original catalogue's receipt: %v", err)
	}
	legacy := item
	legacy.wire = sign(claim.Encode(), []byte(issuer))
	if _, err := VerifyLoggedStatusMutation(loggedFixtureBytes(legacy), issuer, catalogue, keys, log, receipt, now); err == nil {
		t.Fatal("accepted a mutation with a Site-only binding")
	}
	replacement := claim
	replacement.Index++
	altered := item
	altered.wire = sign(replacement.Encode(), binding[:])
	if _, err := VerifyLoggedStatusMutation(loggedFixtureBytes(altered), issuer, catalogue, keys, log, receipt, now); !errors.Is(err, ErrCredentialReceipt) {
		t.Fatalf("accepted freshly signed replacement at the old receipt: %v", err)
	}
	replacement.Revoked = false
	altered.wire = sign(replacement.Encode(), binding[:])
	if _, err := VerifyLoggedStatusMutation(loggedFixtureBytes(altered), issuer, catalogue, keys, log, receipt, now); !errors.Is(err, ErrClaim) {
		t.Fatalf("accepted a signed clear-bit mutation: %v", err)
	}
	altered.wire = sign(claim.Encode(), nil)
	if _, err := VerifyLoggedStatusMutation(loggedFixtureBytes(altered), issuer, catalogue, keys, log, receipt, now); err == nil {
		t.Fatal("accepted a mutation with empty Site context")
	}
}
