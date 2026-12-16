//go:build linux || darwin

package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
)

// This test executable is run by the Rust live drill before the stock process
// loads the signed publications. Only public synthetic fixture keys are used.
func TestProductionNebulaEnrollmentWitness(t *testing.T) {
	root := os.Getenv("PRUDENT_TEST_NEBULA_FIXTURE")
	if root == "" {
		t.Skip("run through the stock Nebula drill")
	}
	nebulaCert := os.Getenv("PRUDENT_TEST_NEBULA_CERT")
	read := func(name string) []byte {
		t.Helper()
		wire, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	const issuer = "did:web:issuer.example"
	_, _, issuerKeys := fixtureKeys(t, 0x31)
	_, _, memberKeys := fixtureKeys(t, 0x32)
	deployment := repeatedBytes32(0x21)
	member := read("member-credential.cbor")
	presentation := read("presentation.cbor")
	initial := read("initial-status.cose")
	envelope, err := cose.Decode(initial, cose.Sign1, maxStatusEnvelopeBytes)
	if err != nil {
		t.Fatal(err)
	}
	bucket, err := DecodeStatusBucketClaim(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	now := bucket.IssuedAtMS
	log, checkpoints := nebulaFixtureCheckpoints(t, read, issuerKeys, member, now)
	verifier, err := NewMembershipVerifier(map[string]KeySet{issuer: issuerKeys}, log)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err = verifier.WithAdmissionAudience(deployment)
	if err != nil {
		t.Fatal(err)
	}
	ref := StatusReference{URL: bucket.URL}
	statusDir := t.TempDir()
	if err := os.Chmod(statusDir, 0700); err != nil {
		t.Fatal(err)
	}
	floor, err := InitializeStatusHistory(statusDir, repeatedBytes32(0x41))
	if err != nil {
		t.Fatal(err)
	}
	history, err := OpenStatusHistory(statusDir, map[string][32]byte{issuer: issuerKeys.Ed25519}, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()
	floor, err = history.Observe(floor, initial, issuer, ref, now)
	if err != nil {
		t.Fatal(err)
	}
	sources := NewMembershipSources(checkpoints, func(site string, ref StatusReference, at uint64) (StatusObservation, error) {
		return history.CurrentObservation(floor, site, ref, at)
	})
	end, err := strconv.ParseUint(string(read("delta-valid-until-ms")), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	start, err := strconv.ParseUint(string(read("delta-issued-at-ms")), 10, 64)
	if err != nil || start > now {
		t.Fatal("invalid Delta approval start")
	}
	set := NebulaDeltaSet{IssuedAtMS: start, ValidUntilMS: end}
	if bundle, err := os.ReadFile(filepath.Join(root, "permitted.cbor")); err == nil {
		set.Bundles = [][]byte{bundle}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	digest, err := set.Fingerprint(deployment, member)
	if err != nil || hex.EncodeToString(digest[:]) != string(read("delta-set.sha256")) {
		t.Fatalf("Rust and Go issuer Delta fingerprints disagree: %v", err)
	}
	verified, err := verifier.Verify(presentation, set.Bundles, sources, now)
	if err != nil || verified.Member.Status != ref || verified.ValidUntilMS != bucket.ValidUntilMS {
		t.Fatalf("projected deadline or status reference differs: %d, %v", verified.ValidUntilMS, err)
	}
	if len(set.Bundles) > 0 && (!slices.Contains(verified.Member.Capabilities, "audit.read") || slices.Contains(verified.Scopes, "audit.read")) {
		t.Fatal("issuer restriction did not remove the original audit scope")
	}
	maxAge, err := strconv.ParseUint(string(read("status-max-age-ms")), 10, 64)
	if err != nil || maxAge == 0 || maxAge > maxStatusValidityMS {
		t.Fatal("invalid configured status age in the fixture")
	}
	certificateDeadline := min(verified.ValidUntilMS, bucket.IssuedAtMS+maxAge, start+maxAge, end)
	witness := DirectNebulaWitness{MaxAuthorityAgeMS: maxAge, DeltaSet: set, ExpectedDeltaFingerprint: digest, Issuer: issuer, RequiredScope: "mesh.peer", WitnessedDevice: memberKeys.Thumbprint(), Deployment: deployment}
	name := nebulaInventorySubject(witness.Deployment, witness.WitnessedDevice)
	var fingerprints [2][32]byte
	for i, fixture := range []struct{ certificate, authorization, network string }{
		{"node-9.crt", "host-authorization.cbor", "10.252.0.9/24"},
		{"node-10.crt", "rotated-authorization.cbor", "10.252.0.10/24"},
	} {
		host, err := verifier.VerifyDirectNebulaEnrollment(member, read(fixture.authorization), witness, sources, now)
		if err != nil {
			t.Fatal(err)
		}
		fingerprints[i] = nebulaFixtureCertificate(t, nebulaCert, filepath.Join(root, fixture.certificate),
			filepath.Join(root, "nebula-trust.crt"), name, hex.EncodeToString(host[:]), fixture.network, certificateDeadline)
	}
	if fingerprints[0] == fingerprints[1] {
		t.Fatal("rotation must issue a distinct fingerprint")
	}
	revocationTime := now + 1
	floor, err = history.Observe(floor, read("https/status.cose"), issuer, ref, revocationTime)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyDirectNebulaEnrollment(member, read("host-authorization.cbor"), witness, sources, revocationTime); !errors.Is(err, ErrMembershipRevoked) {
		t.Fatalf("revoked member enrollment returned %v", err)
	}
	refs := make([]NebulaWithdrawalReference, 0, len(verified.status))
	for _, r := range verified.status {
		refs = append(refs, NebulaWithdrawalReference{Issuer: r.issuer, Status: r.ref})
	}
	if len(refs) != 1+len(set.Bundles) {
		t.Fatal("missing status dependency")
	}
	if len(set.Bundles) > 0 {
		if _, err := verifier.Verify(presentation, nil, sources, revocationTime); err != nil {
			t.Fatalf("base membership should remain current: %v", err)
		}
		omitted := witness
		omitted.DeltaSet.Bundles = nil
		if _, err := verifier.VerifyDirectNebulaEnrollment(member, read("host-authorization.cbor"), omitted, sources, revocationTime); !errors.Is(err, ErrDirectNebulaWitness) {
			t.Fatal("accepted incomplete issuer Delta set")
		}
	}
	outcome, err := history.ReconcileNebulaWithdrawals(floor, deployment,
		[]RecordedNebulaTarget{{Subject: verified.Member.Thumbprint, References: refs}},
		roughtime.Interval{EarliestMS: revocationTime, LatestMS: revocationTime})
	wantMarker := NebulaRemovalMarker{Name: name, Deployment: hex.EncodeToString(deployment[:]), RevokedAtMS: revocationTime}
	if err != nil || outcome.UnavailableReferences != 0 || !slices.Equal(outcome.Markers, []NebulaRemovalMarker{wantMarker}) {
		t.Fatalf("withdrawal from the logged member and status: %+v, %v", outcome, err)
	}
	nebulaFixturePublications(t, root, read, deployment, fingerprints)
}

func nebulaFixtureCheckpoints(t *testing.T, read func(string) []byte, issuer KeySet, member []byte, now uint64) (
	CredentialLogPin, func(transparency.CheckpointReference) (transparency.CheckpointReceipt, error)) {
	t.Helper()
	const origin = "log.example/prudent"
	key, err := note.NewEd25519VerifierKey(origin, issuer.Ed25519[:])
	if err != nil {
		t.Fatal(err)
	}
	pin, err := transparency.NewCheckpointPin(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	tiles := read("https/checkpoint-tile.bin")
	if len(tiles) != 128 {
		t.Fatal("expected a four-leaf log tile")
	}
	floor := transparency.CheckpointFloor{Origin: origin, LogID: pin.LogID(), TreeSize: 1,
		RootHash: [32]byte(tiles[:32]), ObservedAtSeconds: now / 1000}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := transparency.InitializeCheckpointStore(directory, pin, read("member-checkpoint.note"), floor); err != nil {
		t.Fatal(err)
	}
	store, err := transparency.OpenCheckpointStore(directory, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	right := sha256.Sum256(append([]byte{1}, tiles[64:]...))
	head, err := store.Advance(floor, read("https/checkpoint.note"), [][32]byte{[32]byte(tiles[32:64]), right}, now/1000)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := LoggedReceiptReference(member)
	if err != nil || reference.TreeSize != 1 || head.Floor().TreeSize != 4 {
		t.Fatalf("expected an older inclusion under the advanced log head: %+v, %v", reference, err)
	}
	return CredentialLogPin{ID: pin.LogID(), Origin: origin}, func(ref transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
		return store.Receipt(head.Floor(), ref)
	}
}

func nebulaFixtureCertificate(t *testing.T, binary, path, trust, name, hostKey, network string, deadline uint64) [32]byte {
	t.Helper()
	if output, err := exec.CommandContext(t.Context(), binary, "verify", "-ca", trust, "-crt", path).CombinedOutput(); err != nil {
		t.Fatalf("stock certificate verification: %v: %s", err, output)
	}
	output, err := exec.CommandContext(t.Context(), binary, "print", "-json", "-path", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	var certs []struct {
		Fingerprint string
		PublicKey   string
		Details     struct {
			Name     string
			Networks []string
			Groups   []string
			NotAfter time.Time
		}
	}
	if err := json.Unmarshal(output, &certs); err != nil {
		t.Fatal(err)
	}
	if len(certs) != 1 {
		t.Fatalf("expected one host certificate in %s", path)
	}
	cert := certs[0]
	expiry := cert.Details.NotAfter.UnixMilli()
	if cert.Details.Name != name || cert.PublicKey != hostKey ||
		!slices.Equal(cert.Details.Networks, []string{network}) ||
		!slices.Equal(cert.Details.Groups, []string{"peers"}) ||
		expiry <= 0 || uint64(expiry) > deadline || deadline-uint64(expiry) > 1_000+2*999 {
		t.Fatalf("stock certificate differs from authorized subject, key, network, groups, or deadline: %+v", cert)
	}
	fingerprint, err := hex.DecodeString(cert.Fingerprint)
	if err != nil || len(fingerprint) != 32 {
		t.Fatalf("invalid upstream fingerprint: %q, %v", cert.Fingerprint, err)
	}
	return [32]byte(fingerprint)
}

func nebulaFixturePublications(t *testing.T, root string, read func(string) []byte, deployment [32]byte, fingerprints [2][32]byte) {
	t.Helper()
	ed, ml, _ := fixtureKeys(t, 0x87)
	both := slices.Clone(fingerprints[:])
	slices.SortFunc(both, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	publisher := read("publisher.cbor")
	directory := filepath.Join(root, "go-publications")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	var receiver NebulaReceiverInventory
	for i, update := range []struct {
		name         string
		fingerprints [][32]byte
	}{
		{"initial.cose", nil},
		{"rotation.cose", fingerprints[:1]},
		{"withdrawals.cose", both},
	} {
		path := filepath.Join("publications", update.name)
		rust := read(path)
		snapshot := cose.NebulaWithdrawals{Deployment: deployment, Generation: uint64(i + 2), Fingerprints: update.fingerprints}
		wire, err := cose.SignNebulaWithdrawals(snapshot, ed, ml)
		if err != nil || !bytes.Equal(wire, rust) {
			t.Fatalf("%s differs from independent Go publication: %v", update.name, err)
		}
		if i == 0 {
			receiver, err = StageNebulaReceiver(wire, sha256.Sum256(rust), deployment, publisher)
		} else {
			receiver, err = receiver.Advance(wire, deployment, publisher)
		}
		if err != nil {
			t.Fatal(err)
		}
		// Feed the independent output to the production receiver and stock Nebula.
		if err := os.WriteFile(filepath.Join(directory, update.name), wire, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
