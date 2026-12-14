package credentials

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

func TestIndependentDisasterAuthorization(t *testing.T) {
	const site = "did:web:site.example"
	const now = uint64(1_700_500_000_000)
	siteEd, siteML, siteKeys := fixtureKeys(t, 0x77)
	_, _, device := fixtureKeys(t, 0xff)
	roster := disasterRoster{site: site, required: 2, issuedAt: now - 1000}
	authority := DisasterAuthorization{
		Site: site, Round: [8]byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA},
		ID: [16]byte(bytes.Repeat([]byte{0x55}, 16)), Keys: device, Thumbprint: device.Thumbprint(),
		Capabilities: []string{"mesh.peer", "audit.read"}, ValidFrom: now, ValidUntil: now + 1000,
	}
	input := disasterSigningInput(disasterOfficerTag, authority.encode(false, false))
	for i, id := range []string{"alice", "bob", "carol"} {
		ed, _, key := fixtureKeys(t, byte(i+1))
		roster.officers = append(roster.officers, disasterOfficer{
			id: id, key: key.Ed25519, validFrom: now - 1000, validUntil: now + 500,
		})
		if i < 2 {
			authority.officers = append(authority.officers, disasterOfficerSignature{
				id: id, signature: [64]byte(ed25519.Sign(ed, input)),
			})
		}
	}
	rootInput := disasterSigningInput(disasterRootTag, authority.encode(true, false))
	authority.rootEd = [64]byte(ed25519.Sign(siteEd, rootInput))
	rootSignature, err := siteML.SignDeterministic(rootInput, nil)
	if err != nil {
		t.Fatal(err)
	}
	copy(authority.rootML[:], rootSignature)

	fixture := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/disaster-authorization", name+".cbor"))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	compare := func(name string, generated []byte) {
		t.Helper()
		if !bytes.Equal(generated, fixture(name)) {
			t.Fatalf("Go did not reproduce %s", name)
		}
	}
	compare("authorization", authority.encode(true, true))
	opening := disasterLogEntry{
		round: authority.Round, previous: disasterGenesis, kind: "round_open",
		timestamp: now - 100, proof: bytes.Repeat([]byte{0xCC}, 64),
	}
	for _, item := range []struct {
		name, purpose string
		payload       []byte
	}{
		{"roster", "disaster-officer-set", roster.encode()},
		{"round-open", "disaster-log-entry", opening.encode()},
	} {
		signed, err := cose.Sign(cose.Sign1, item.payload, item.purpose, nil, siteEd, nil)
		if err != nil {
			t.Fatal(err)
		}
		generated, err := signed.Encode()
		if err != nil {
			t.Fatal(err)
		}
		compare(item.name, generated)
	}

	for _, check := range []struct {
		auth, roster, round string
		from, until         uint64
		want                error
	}{
		{"authorization", "roster", "round-open", now, now + 500, nil},
		{"authorization", "roster", "round-open", now - 1, now + 1, ErrTime},
		{"authorization", "roster", "round-open", now, now + 1000, ErrTime},
		{"authorization", "roster", "round-open", now + 1, now, ErrTime},
		{"authorization", "roster", "round-open", now, now + 501, ErrDisasterQuorum},
		{"authorization-duplicate", "roster", "round-open", now, now, ErrDisasterQuorum},
		{"authorization-subject", "roster", "round-open", now, now, ErrThumbprint},
		{"authorization-ml-dsa", "roster", "round-open", now, now, ErrDisasterRoot},
		{"authorization", "roster-alias", "round-open", now, now, ErrDisasterRoster},
		{"authorization", "roster-purpose", "round-open", now, now, ErrDisasterRoster},
		{"authorization", "roster", "round-future", now, now, ErrDisasterRound},
		{"authorization", "roster", "round-genesis", now, now, ErrDisasterRound},
	} {
		claim, err := VerifyDisasterAuthorization(
			fixture(check.auth), fixture(check.roster), fixture(check.round),
			site, siteKeys, roughtime.Interval{EarliestMS: check.from, LatestMS: check.until},
		)
		if !errors.Is(err, check.want) {
			t.Fatalf("%s/%s/%s at [%d,%d]: got %v, want %v", check.auth, check.roster, check.round, check.from, check.until, err, check.want)
		}
		if check.want == nil && (claim.Thumbprint != authority.Thumbprint || claim.Round != authority.Round) {
			t.Fatal("verified claim does not name the expected identity and round")
		}
	}
}
