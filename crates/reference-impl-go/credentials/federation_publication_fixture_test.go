package credentials

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const publicationCorpus = "../../../spec/vectors/federation-publication"
const replacementPublicationOffsetMS = 2_002

var regeneratePublicationCorpus = flag.Bool("regenerate-federation-publication", false, "write shared federation publication fixtures")

type federationPublicationFloor struct {
	Origin     string `json:"origin"`
	LogID      string `json:"log_id"`
	RootHash   string `json:"root_hash"`
	TreeSize   uint64 `json:"tree_size"`
	ObservedAt uint64 `json:"observed_at"`
}

func readPublicationFixture(t *testing.T, name string) []byte {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join(publicationCorpus, name))
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func regenerateFederationPublicationCorpus(t *testing.T, now, statusValidityMS uint64) ([]byte, map[string]KeySet) {
	t.Helper()
	write := func(name string, generated []byte) []byte {
		t.Helper()
		if *regeneratePublicationCorpus {
			if err := os.WriteFile(filepath.Join(publicationCorpus, name), generated, 0644); err != nil {
				t.Fatal(err)
			}
		}
		wire := readPublicationFixture(t, name)
		if !bytes.Equal(wire, generated) {
			t.Fatalf("%s differs from independent Go fixture producer", name)
		}
		return wire
	}
	raw, err := os.ReadFile(filepath.Join(carrierCorpus, "positive/vc-presentation-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	rust, err := DecodePresentation(raw)
	if err != nil {
		t.Fatal(err)
	}
	type artifact struct {
		wire            []byte
		purpose, issuer string
		seed            byte
	}
	memberEnvelope, err := decodeLoggedHybrid44(rust.Member, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	member, err := DecodeMemberClaim(memberEnvelope.envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	delta := CapabilityDeltaClaim{
		ID: [16]byte{0x62}, MemberID: member.ID, Issuer: member.Issuer,
		Added: []string{"mesh.gateway"}, Removed: []string{"mesh.bootstrap"},
		ValidFrom: now, ValidUntil: now + 4*statusValidityMS,
		Status: StatusReference{URL: "https://d.example/status/1.cbor", Bucket: 1},
	}
	payload, err := delta.Encode()
	if err != nil {
		t.Fatal(err)
	}
	deltaCarrier := signPublicationArtifact(t, payload, "capability-delta", 0x96)

	intermediate, err := decodeLoggedHybrid44(rust.Chain[1], maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := DecodeXSiteClaim(intermediate.envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	replacement.ID = [16]byte{0x63}
	replacement.ValidFrom = now + replacementPublicationOffsetMS
	// The revoked slot remains set in the same signed bucket.
	replacement.Status.Index = (replacement.Status.Index + 1) % 8
	payload, err = replacement.Encode()
	if err != nil {
		t.Fatal(err)
	}
	replacementCarrier := signPublicationArtifact(t, payload, "x-site-trust", 0x92)
	artifacts := []artifact{
		{rust.Member, "member-vc", "did:web:d.example", 0x96},
		{rust.Chain[0], "x-site-trust", "did:web:a.example", 0x91},
		{rust.Chain[1], "x-site-trust", "did:web:b.example", 0x92},
		{rust.Chain[2], "x-site-trust", "did:web:c.example", 0x93},
		{rust.Groups[0], "federation-group", "did:web:a.example", 0x91},
		{deltaCarrier, "capability-delta", member.Issuer, 0x96},
	}
	keys := map[string]KeySet{}
	var entries []loggedTestArtifact
	clear, err := hex.DecodeString("1f8b08000000000000ff6300008def02d201000000")
	if err != nil {
		t.Fatal(err)
	}
	for i, item := range artifacts {
		signer, _, keyset := fixtureKeys(t, item.seed)
		keys[item.issuer] = keyset
		logged, err := decodeLoggedHybrid44(item.wire, maxCarrierCredential)
		if err != nil {
			t.Fatal(err)
		}
		ref := publicationStatusReference(t, item.purpose, logged.envelope.Payload)
		if ref.Index >= 8 {
			t.Fatalf("fixture status index %d exceeds its bucket", ref.Index)
		}
		base := StatusBucketClaim{
			Issuer: item.issuer, URL: ref.URL, Bucket: ref.Bucket, Size: 8,
			IssuedAtMS: now, ValidUntilMS: now + statusValidityMS, Compressed: clear,
		}
		revoked := base
		revoked.IssuedAtMS += 2_000
		revoked.Generation = 1
		var compressed bytes.Buffer
		gzipper := gzip.NewWriter(&compressed)
		if _, err := gzipper.Write([]byte{0x80 >> ref.Index}); err != nil {
			t.Fatal(err)
		}
		if err := gzipper.Close(); err != nil {
			t.Fatal(err)
		}
		revoked.Compressed = compressed.Bytes()
		renewed := base
		renewed.Generation = 1
		renewed.IssuedAtMS += 1_000
		renewed.ValidUntilMS += statusValidityMS
		for _, variant := range []struct {
			prefix string
			claim  StatusBucketClaim
		}{
			{"status", base}, {"revoked", revoked}, {"renewed", renewed},
		} {
			payload, err := variant.claim.Encode()
			if err != nil {
				t.Fatal(err)
			}
			status, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, signer, nil)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := status.Encode()
			if err != nil {
				t.Fatal(err)
			}
			write(fmt.Sprintf("%s-%d.cose", variant.prefix, i), wire)
		}
		entries = append(entries, loggedTestArtifact{item.wire, item.purpose, keyset})
	}

	entries = append(entries, loggedTestArtifact{replacementCarrier, "x-site-trust", keys[replacement.Issuer]})
	logged, _, receipt, key, note := signedLoggedTestCorpus(t, now, entries)
	floor := receipt.HeadFloor()
	floorWire, err := json.MarshalIndent(federationPublicationFloor{
		Origin: floor.Origin, LogID: hex.EncodeToString(floor.LogID[:]),
		RootHash: hex.EncodeToString(floor.RootHash[:]), TreeSize: floor.TreeSize, ObservedAt: floor.ObservedAtSeconds,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	write("checkpoint-floor.json", append(floorWire, '\n'))
	write("checkpoint.note", note)
	write("checkpoint-verifier-key.txt", []byte(key+"\n"))
	write("delta.cbor", logged[5].encode())
	replacementWire := write("replacement-link.cbor", logged[6].encode())
	replacementBundle := XSiteTrustBundle{
		Issuer: replacement.Issuer, PublishedMS: replacement.ValidFrom, TCs: [][]byte{replacementWire},
	}
	replacementPublication, err := replacementBundle.Encode()
	if err != nil {
		t.Fatal(err)
	}
	write("replacement-publication.cbor", replacementPublication)
	presentation := Presentation{
		Member: write("member.cbor", logged[0].encode()),
		Groups: [][]byte{write("group.cbor", logged[4].encode())},
	}
	for i := range 3 {
		carrier := write(fmt.Sprintf("link-%d.cbor", i), logged[i+1].encode())
		presentation.Chain = append(presentation.Chain, carrier)
		bundle := XSiteTrustBundle{Issuer: artifacts[i+1].issuer, PublishedMS: now, TCs: [][]byte{carrier}}
		wire, err := bundle.Encode()
		if err != nil {
			t.Fatal(err)
		}
		write(fmt.Sprintf("published-%d.cbor", i), wire)
		bundle.TCs = nil
		wire, err = bundle.Encode()
		if err != nil {
			t.Fatal(err)
		}
		write(fmt.Sprintf("empty-%d.cbor", i), wire)
	}
	wire, err := presentation.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return wire, keys
}

func signPublicationArtifact(t *testing.T, payload []byte, purpose string, seed byte) []byte {
	t.Helper()
	ed, ml, _ := fixtureKeys(t, seed)
	envelope, err := cose.Sign(cose.Hybrid44, payload, purpose, nil, ed, ml)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return loggedFixtureBytes(loggedEnvelope{wire: wire, size: 1})
}

func publicationStatusReference(t *testing.T, purpose string, payload []byte) StatusReference {
	t.Helper()
	switch purpose {
	case "member-vc":
		claim, err := DecodeMemberClaim(payload)
		if err == nil {
			return claim.Status
		}
		t.Fatal(err)
	case "x-site-trust":
		claim, err := DecodeXSiteClaim(payload)
		if err == nil {
			return claim.Status
		}
		t.Fatal(err)
	case "capability-delta":
		claim, err := DecodeCapabilityDeltaClaim(payload)
		if err == nil {
			return claim.Status
		}
		t.Fatal(err)
	case "federation-group":
		claim, err := DecodeFederationGroupClaim(payload)
		if err == nil {
			return claim.Status
		}
		t.Fatal(err)
	default:
		t.Fatalf("unexpected fixture purpose %s", purpose)
	}
	return StatusReference{}
}
