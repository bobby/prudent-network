package credentials

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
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

func TestScopedDisasterAuthorizationAndRecovery(t *testing.T) {
	const (
		site = "did:web:site.example"
		now  = uint64(1_700_500_000_000)
	)
	rootEd, rootML, keys := fixtureKeys(t, 0x77)
	read := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join("../../../spec/vectors/disaster-authorization", name+".cbor"))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	rosterWire := read("roster")
	roster, err := cose.Decode(rosterWire, cose.Sign1, maxDisasterRoster)
	if err != nil {
		t.Fatal(err)
	}
	deployment := DisasterDeployment{
		Audience:          repeatedBytes32(0xA1),
		Network:           [5]byte{0xB1, 0xB1, 0xB1, 0xB1, 0xB1},
		OfficerGeneration: sha256.Sum256(roster.Payload),
		Round:             [8]byte(bytes.Repeat([]byte{0xAA}, 8)),
	}
	binding, err := deployment.binding(site, keys)
	if err != nil {
		t.Fatal(err)
	}
	wire := read("scoped-authorization")
	auth, err := decodeDisasterAuthorization(wire)
	if err != nil {
		t.Fatal(err)
	}
	input := scopedDisasterSigningInput(disasterOfficerTag, disasterScopedOfficerTag, auth.encode(false, false), binding)
	for i := range auth.officers {
		officerEd, _, _ := fixtureKeys(t, byte(i+1))
		auth.officers[i].signature = [64]byte(ed25519.Sign(officerEd, input))
	}
	rootInput := scopedDisasterSigningInput(disasterRootTag, disasterScopedRootTag, auth.encode(true, false), binding)
	auth.rootEd = [64]byte(ed25519.Sign(rootEd, rootInput))
	signature, err := rootML.SignDeterministic(rootInput, nil)
	if err != nil {
		t.Fatal(err)
	}
	copy(auth.rootML[:], signature)
	if !bytes.Equal(wire, auth.encode(true, true)) {
		t.Fatal("Go did not reproduce the scoped authorization")
	}
	sign := func(entry disasterLogEntry) []byte {
		t.Helper()
		env, err := cose.Sign(cose.Sign1, entry.encode(), "disaster-log-entry", binding, rootEd, nil)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := env.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	opening := disasterLogEntry{round: auth.Round, timestamp: now - 100, kind: "round_open",
		previous: disasterGenesis, proof: bytes.Repeat([]byte{0xCC}, 64)}
	openWire := sign(opening)
	if !bytes.Equal(openWire, read("scoped-round-open")) {
		t.Fatal("Go did not reproduce the scoped round opening")
	}
	issue := disasterLogEntry{seq: 1, round: auth.Round, timestamp: now, kind: "issuance",
		previous: sha256.Sum256(opening.encode()), payload: wire}
	records := [][]byte{openWire, sign(issue)}
	floor, err := VerifyDisasterLogPrefixScoped(records, site, keys, auth.Round, DisasterLogFloor{}, deployment)
	if err != nil {
		t.Fatal(err)
	}
	retained := RetainedDisasterRound{Round: auth.Round, Floor: floor}
	at := roughtime.Interval{EarliestMS: now, LatestMS: now}
	peer, err := VerifyRecoveredDisasterPeerScoped(wire, rosterWire, records, retained, site, keys, at, deployment)
	if err != nil || peer.Thumbprint != auth.Thumbprint {
		t.Fatalf("recovered peer: %v", err)
	}
	foreign := deployment
	foreign.Audience[31] ^= 1
	otherNetwork := deployment
	otherNetwork.Network[4] ^= 1
	otherRoster := deployment
	otherRoster.OfficerGeneration[31] ^= 1
	otherRound := deployment
	otherRound.Round[7] ^= 1
	for _, policy := range []DisasterDeployment{foreign, otherNetwork, otherRoster, otherRound} {
		if _, err := VerifyDisasterAuthorizationScoped(wire, rosterWire, openWire, site, keys, at, policy); err == nil {
			t.Fatal("foreign deployment policy authorized the device")
		}
		if _, err := VerifyRecoveredDisasterPeerScoped(wire, rosterWire, records, retained, site, keys, at, policy); err == nil {
			t.Fatal("foreign deployment policy recovered the peer")
		}
	}
	if _, err := VerifyDisasterAuthorization(wire, rosterWire, openWire, site, keys, at); err == nil {
		t.Fatal("an empty-binding context accepted a scoped credential")
	}
	close := disasterLogEntry{seq: 2, round: auth.Round, timestamp: now, kind: "round_close",
		previous: sha256.Sum256(issue.encode())}
	records = append(records, sign(close))
	if _, err := VerifyRecoveredDisasterPeerScoped(wire, rosterWire, records, retained, site, keys, at, deployment); !errors.Is(err, ErrDisasterClosed) {
		t.Fatalf("recovered a peer after the signed close: %v", err)
	}
	batch := DisasterBatch{
		Site: site, Round: auth.Round, Opened: opening.timestamp, Closed: close.timestamp,
		Head: sha256.Sum256(close.encode()), records: records,
	}
	signedBatch, err := cose.Sign(cose.Hybrid44, batch.encode(), disasterBatchPurpose, binding, rootEd, rootML)
	if err != nil {
		t.Fatal(err)
	}
	batchWire, err := signedBatch.Encode()
	if err != nil {
		t.Fatal(err)
	}
	carrier := loggedEnvelope{wire: batchWire, size: 1}
	artifacts := []loggedTestArtifact{{wire: carrier.encode(), purpose: disasterBatchPurpose, issuer: keys}}
	logged, log, receipt, _, _ := signedLoggedTestCorpusBinding(t, now, artifacts, binding)
	_, reconciled, err := ReconcileLoggedDisasterBatchScoped(logged[0].encode(), site, keys, retained, log, receipt, at, deployment)
	full, floorErr := VerifyDisasterLogPrefixScoped(records, site, keys, auth.Round, floor, deployment)
	if err != nil || floorErr != nil || reconciled != full {
		t.Fatalf("scoped reconciliation: %v, floor: %v", err, floorErr)
	}
	if _, _, err := ReconcileLoggedDisasterBatchScoped(logged[0].encode(), site, keys, retained, log, receipt, at, foreign); err == nil {
		t.Fatal("accepted a batch from another deployment")
	}
	wrong, wrongLog, wrongReceipt, _, _ := signedLoggedTestCorpusBinding(t, now, artifacts, nil)
	if _, err := VerifyLoggedDisasterBatchScoped(wrong[0].encode(), site, keys, wrongLog, wrongReceipt, now, deployment); err == nil {
		t.Fatal("accepted a valid scoped batch with an empty-binding receipt")
	}

}
