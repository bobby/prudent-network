package credentials

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func TestLockedLoggedCredentialReceipts(t *testing.T) {
	// The locked Rust carrier uses a synthetic log ID, with test-model
	// checkpoint selection supplied separately.
	wire, err := os.ReadFile(filepath.Join(carrierCorpus, "positive/vc-presentation-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := DecodePresentation(wire)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		wire            []byte
		purpose, issuer string
		seed            byte
	}{
		{presentation.Member, "member-vc", "did:web:d.example", 0x96},
		{presentation.Chain[0], "x-site-trust", "did:web:a.example", 0x91},
		{presentation.Chain[1], "x-site-trust", "did:web:b.example", 0x92},
		{presentation.Chain[2], "x-site-trust", "did:web:c.example", 0x93},
		{presentation.Groups[0], "federation-group", "did:web:a.example", 0x91},
	}
	// The checkpoint selected by the Rust test log model is the same for
	// all five credentials, including the non-power-of-two inclusion paths.
	reference, err := LoggedReceiptReference(presentation.Member)
	if err != nil || reference.TreeSize != 6 {
		t.Fatalf("fixture checkpoint size = %d, %v", reference.TreeSize, err)
	}
	for _, c := range cases {
		t.Run(c.purpose+"/"+c.issuer, func(t *testing.T) {
			_, _, keys := fixtureKeys(t, c.seed)
			item, err := decodeLoggedHybrid44(c.wire, maxCarrierCredential)
			if err != nil {
				t.Fatal(err)
			}
			if err := item.envelope.Verify(c.purpose, nil, keys.Ed25519[:], keys.MLDSA[:]); err != nil {
				t.Fatal(err)
			}
			if err := item.verifyInclusion(c.purpose, nil, keys, repeatedBytes32(0x97), reference); err != nil {
				t.Fatal(err)
			}
			if regenerated := loggedFixtureBytes(item); !bytes.Equal(regenerated, c.wire) {
				t.Fatal("Rust receipt did not round-trip byte for byte")
			}
		})
	}
	for _, name := range []string{"bare-cose", "missing-receipt", "proof-too-long", "single-leg"} {
		wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/transparency/negative", name+".cbor"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := LoggedReceiptReference(wire); err == nil {
			t.Fatal("accepted invalid transparency vector", name)
		}
	}
}

func loggedFixtureBytes(l loggedHybrid44) []byte {
	wire := appendBytes([]byte{0xa4, 0, 1, 1}, l.wire)
	wire = appendBytes(append(wire, 2), l.opening[:])
	wire = appendBytes(append(wire, 3, 0xa3, 0, 1, 1, 0xa3, 0, 1, 1), l.anchor.Public[:])
	wire = appendBytes(append(wire, 2), l.anchor.Signature[:])
	wire = appendBytes(append(wire, 2, 0xa5, 0, 1, 1), l.log[:])
	wire = appendHead(append(wire, 2), 0, l.index)
	wire = appendHead(append(wire, 3), 4, uint64(len(l.path)))
	for _, sibling := range l.path {
		wire = appendBytes(wire, sibling[:])
	}
	wire = appendHead(append(wire, 4, 0xa3, 0, 1, 1), 0, l.size)
	return appendBytes(append(wire, 2), l.root[:])
}

type loggedTestArtifact struct {
	wire    []byte
	purpose string
	issuer  KeySet
}

func signedLoggedTestArtifacts(t *testing.T, now uint64, entries []loggedTestArtifact) ([]loggedHybrid44, CredentialLogPin, transparency.CheckpointReceipt) {
	t.Helper()
	const origin = "conformance.example/credential-log"
	const name = "conformance.example/credential-log-key"
	seed := bytes.Repeat([]byte{0x71}, ed25519.SeedSize)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	key, err := note.NewEd25519VerifierKey(name, pub)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(key)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, verifier.KeyHash(),
		base64.StdEncoding.EncodeToString(append([]byte{1}, seed...))))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	policy := CredentialLogPin{ID: pin.LogID(), Origin: origin}

	var hashes []tlog.Hash
	reader := tlog.HashReaderFunc(func(indices []int64) ([]tlog.Hash, error) {
		result := make([]tlog.Hash, 0, len(indices))
		for _, index := range indices {
			result = append(result, hashes[index])
		}
		return result, nil
	})
	var logged []loggedHybrid44
	for i, e := range entries {
		item, err := decodeLoggedHybrid44(e.wire, maxCarrierCredential)
		if err != nil {
			t.Fatal(err)
		}
		item.index, item.size, item.log = uint64(i), uint64(len(entries)), policy.ID
		context, err := cose.ExternalAAD(e.purpose, nil)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := transparency.Digest(context, e.issuer.Thumbprint(), item.log, item.opening, item.wire)
		if err != nil {
			t.Fatal(err)
		}
		item.anchor, err = transparency.Sign(digest, repeatedBytes32(byte(i+1)))
		if err != nil {
			t.Fatal(err)
		}
		entry, err := item.anchor.Entry(digest)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := tlog.StoredHashes(int64(i), entry, reader)
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, stored...)
		logged = append(logged, item)
	}
	treeSize := int64(len(logged))
	root, err := tlog.TreeHash(treeSize, reader)
	if err != nil {
		t.Fatal(err)
	}
	for i := range logged {
		proof, err := tlog.ProveRecord(treeSize, int64(i), reader)
		if err != nil {
			t.Fatal(err)
		}
		logged[i].root = [32]byte(root)
		logged[i].path = nil
		for _, sibling := range proof {
			logged[i].path = append(logged[i].path, [32]byte(sibling))
		}
	}
	signed, err := note.Sign(&note.Note{Text: fmt.Sprintf("%s\n%d\n%s\n", origin, treeSize, base64.StdEncoding.EncodeToString(root[:]))}, signer)
	if err != nil {
		t.Fatal(err)
	}
	head, err := pin.Restore(signed, transparency.CheckpointFloor{Origin: origin, LogID: policy.ID,
		RootHash: [32]byte(root), TreeSize: uint64(treeSize), ObservedAtSeconds: now / 1000})
	if err != nil {
		t.Fatal(err)
	}
	return logged, policy, head.Receipt()
}

func TestLoggedCredentialVerificationAgainstSignedNote(t *testing.T) {
	const now = 1_750_000_000_000
	wire, err := os.ReadFile(filepath.Join(carrierCorpus, "positive/vc-presentation-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := DecodePresentation(wire)
	if err != nil {
		t.Fatal(err)
	}
	_, _, siteA := fixtureKeys(t, 0x91)
	memberEd, memberML, siteD := fixtureKeys(t, 0x96)
	logged, policy, receipt := signedLoggedTestArtifacts(t, now, []loggedTestArtifact{
		{presentation.Member, "member-vc", siteD},
		{presentation.Chain[0], "x-site-trust", siteA},
		{presentation.Groups[0], "federation-group", siteA},
	})
	member, err := VerifyLoggedMember(loggedFixtureBytes(logged[0]), "did:web:d.example", siteD, policy, receipt, now)
	_, _, expectedMember := fixtureKeys(t, 0x94)
	if err != nil || member.Keys != expectedMember {
		t.Fatalf("member verification: %v", err)
	}
	if link, err := VerifyLoggedXSite(loggedFixtureBytes(logged[1]), "did:web:a.example", siteA, policy, receipt, now); err != nil || link.Subject != "did:web:b.example" {
		t.Fatalf("trust link verification: %v", err)
	}
	if group, err := VerifyLoggedFederationGroup(loggedFixtureBytes(logged[2]), "did:web:a.example", siteA, policy, receipt, now); err != nil || len(group.MemberSites) != 4 {
		t.Fatalf("group verification: %v", err)
	}
	member.Capabilities = []string{"mesh.peer"}
	newPayload, err := member.Encode()
	if err != nil {
		t.Fatal(err)
	}
	changed := logged[0]
	// Produce a correctly signed replacement with the same credential ID and
	// empty binding, as required by the actual Member VC profile.
	env, err := cose.Sign(cose.Hybrid44, newPayload, "member-vc", nil, memberEd, memberML)
	if err != nil {
		t.Fatal(err)
	}
	changed.wire, err = env.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMember(changed.wire, member.Issuer, siteD.Ed25519[:], siteD.MLDSA[:], now); err != nil {
		t.Fatal("replacement signature must independently authenticate", err)
	}
	for _, c := range []struct {
		name   string
		change func(*loggedHybrid44)
	}{
		{"same ID with different signed scopes", func(l *loggedHybrid44) { l.wire = changed.wire }},
		{"opening", func(l *loggedHybrid44) { l.opening[0] ^= 1 }},
		{"index", func(l *loggedHybrid44) { l.index++ }},
		{"path", func(l *loggedHybrid44) { l.path = slices.Clone(l.path); l.path[0][0] ^= 1 }},
		{"anchor", func(l *loggedHybrid44) { l.anchor.Signature[0] ^= 1 }},
		{"root", func(l *loggedHybrid44) { l.root[0] ^= 1 }},
		{"embedded log identity", func(l *loggedHybrid44) { l.log[0] ^= 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			item := logged[0]
			c.change(&item)
			if _, err := VerifyLoggedMember(loggedFixtureBytes(item), member.Issuer, siteD, policy, receipt, now); !errors.Is(err, ErrCredentialReceipt) {
				t.Fatal("altered credential receipt accepted or rejected at the wrong layer", err)
			}
		})
	}
	if _, err := VerifyLoggedMember(loggedFixtureBytes(logged[0]), member.Issuer, siteD, policy,
		receipt, now-1); !errors.Is(err, ErrTime) {
		t.Fatal("accepted an observation before its local observation time", err)
	}
	for _, bad := range []CredentialLogPin{{ID: policy.ID, Origin: "another.example/log"}, {Origin: policy.Origin}} {
		if _, err := VerifyLoggedMember(loggedFixtureBytes(logged[0]), member.Issuer, siteD, bad, receipt, now); !errors.Is(err, ErrCredentialReceipt) {
			t.Fatal("accepted unexpected pinned checkpoint", err)
		}
	}
	otherTransportKeys := siteD
	otherTransportKeys.X25519[0] ^= 1
	if _, err := VerifyLoggedMember(loggedFixtureBytes(logged[0]), member.Issuer, otherTransportKeys,
		policy, receipt, now); !errors.Is(err, ErrCredentialReceipt) {
		t.Fatal("receipt did not bind the issuer's full four-key identity", err)
	}
}
