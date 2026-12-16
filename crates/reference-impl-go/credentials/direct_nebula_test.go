package credentials

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	nebulaWitnessTime   = 1_750_000_000_000
	nebulaWitnessIssuer = "did:web:d.example"
)

func TestDirectNebulaEnrollmentWitness(t *testing.T) {
	wire, err := os.ReadFile(filepath.Join(carrierCorpus, "positive", "vc-presentation-multihop.cbor"))
	if err != nil {
		t.Fatal(err)
	}
	presentation, err := DecodePresentation(wire)
	if err != nil {
		t.Fatal(err)
	}
	issuerEd, issuerML, issuer := fixtureKeys(t, 0x96)
	memberEd, memberML, memberKeys := fixtureKeys(t, 0x94)
	witness := DirectNebulaWitness{
		Issuer:          nebulaWitnessIssuer,
		WitnessedDevice: memberKeys.Thumbprint(), RequiredScope: "mesh.peer",
		Deployment: repeatedBytes32(0x31),
	}
	original, err := decodeLoggedHybrid44(presentation.Member, maxCarrierCredential)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := cose.Sign(cose.Hybrid44, original.envelope.Payload, "member-vc", witness.Deployment[:], issuerEd, issuerML)
	if err != nil {
		t.Fatal(err)
	}
	original.wire, err = enrolled.Encode()
	if err != nil {
		t.Fatal(err)
	}
	artifacts, log, receipt, _, _ := signedLoggedTestCorpusBinding(t, nebulaWitnessTime,
		[]loggedTestArtifact{{loggedFixtureBytes(original), "member-vc", issuer}}, witness.Deployment[:])
	member := loggedFixtureBytes(artifacts[0])
	witness.DeltaSet = NebulaDeltaSet{IssuedAtMS: nebulaWitnessTime, ValidUntilMS: nebulaWitnessTime + 2000}
	witness.ExpectedDeltaFingerprint, err = witness.DeltaSet.Fingerprint(witness.Deployment, member)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewMembershipVerifier(map[string]KeySet{nebulaWitnessIssuer: issuer}, log)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err = verifier.WithAdmissionAudience(witness.Deployment)
	if err != nil {
		t.Fatal(err)
	}
	host := repeatedBytes32(0x32)
	binding := nebulaHostBinding(witness.Deployment, memberKeys)
	envelope, err := cose.Sign(cose.Hybrid44, appendBytes(nil, host[:]), nebulaHostKeyPurpose, binding[:], memberEd, memberML)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}

	decide := func(witness DirectNebulaWitness, status StatusObservation, now uint64) ([32]byte, error) {
		sources := NewMembershipSources(func(reference transparency.CheckpointReference) (transparency.CheckpointReceipt, error) {
			if reference != receipt.Reference() {
				return transparency.CheckpointReceipt{}, ErrCredentialReceipt
			}
			return receipt, nil
		}, func(string, StatusReference, uint64) (StatusObservation, error) {
			return status, nil
		})
		return verifier.VerifyDirectNebulaEnrollment(member, authorization, witness, sources, now)
	}
	clear := directEnrollmentStatus(t, 0x96, 0, "https://d.example/status/0.cbor", 0, nil)
	got, err := decide(witness, clear, nebulaWitnessTime)
	if err != nil || got != host {
		t.Fatalf("authorized host differs from the exported key: %x, %v", got, err)
	}
	bounded := witness
	bounded.MaxAuthorityAgeMS = 1000
	if _, err := decide(bounded, clear, nebulaWitnessTime); !errors.Is(err, ErrTime) {
		t.Fatalf("expected status age cutoff: %v", err)
	}
	bounded.MaxAuthorityAgeMS++
	if _, err := decide(bounded, clear, nebulaWitnessTime); err != nil {
		t.Fatalf("status still current: %v", err)
	}
	bounded.DeltaSet.IssuedAtMS -= bounded.MaxAuthorityAgeMS
	bounded.ExpectedDeltaFingerprint, err = bounded.DeltaSet.Fingerprint(bounded.Deployment, member)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decide(bounded, clear, nebulaWitnessTime); !errors.Is(err, ErrDirectNebulaWitness) {
		t.Fatalf("expected Delta approval age cutoff: %v", err)
	}
	revoked := directEnrollmentStatus(t, 0x96, 0x40, "https://d.example/status/0.cbor", 0, &clear)
	wrongKey := directEnrollmentStatus(t, 0x50, 0, "https://d.example/status/0.cbor", 0, nil)
	wrongBucket := directEnrollmentStatus(t, 0x96, 0, "https://d.example/status/0.cbor", 1, nil)
	for _, test := range []struct {
		name   string
		status StatusObservation
		nowMS  uint64
		want   error
	}{
		{"missing status", StatusObservation{}, nebulaWitnessTime, ErrStatusReference},
		{"wrong issuer key for status", wrongKey, nebulaWitnessTime, ErrStatusReference},
		{"wrong status bucket", wrongBucket, nebulaWitnessTime, ErrStatusReference},
		{"stale status", clear, nebulaWitnessTime + 1_000, ErrTime},
		{"revoked current member", revoked, nebulaWitnessTime, ErrMembershipRevoked},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := decide(witness, test.status, test.nowMS)
			if !errors.Is(err, test.want) || got != ([32]byte{}) {
				t.Fatalf("expected no authorization and %v, got %x, %v", test.want, got, err)
			}
		})
	}

	for _, at := range []uint64{nebulaWitnessTime - 1, witness.DeltaSet.ValidUntilMS} {
		if _, err := decide(witness, clear, at); !errors.Is(err, ErrDirectNebulaWitness) {
			t.Fatalf("accepted time outside the issuer interval: %v", err)
		}
	}
	missing := witness
	missing.ExpectedDeltaFingerprint = [32]byte{}
	if _, err := decide(missing, clear, nebulaWitnessTime); !errors.Is(err, ErrDirectNebulaWitness) {
		t.Fatalf("missing empty set approval: %v", err)
	}
	wrongWitness := witness
	wrongWitness.WitnessedDevice[31] ^= 1
	if got, err := decide(wrongWitness, clear, nebulaWitnessTime); !errors.Is(err, ErrDirectNebulaWitness) || got != ([32]byte{}) {
		t.Fatalf("expected no authorization for a different witness, got %x, %v", got, err)
	}
	missingScope := witness
	missingScope.RequiredScope = "mesh.gateway"
	if got, err := decide(missingScope, clear, nebulaWitnessTime); !errors.Is(err, ErrDirectNebulaWitness) || got != ([32]byte{}) {
		t.Fatalf("expected no authorization without the required scope, got %x, %v", got, err)
	}
	wrongDeployment := witness
	wrongDeployment.Deployment[31] ^= 1
	if got, err := decide(wrongDeployment, clear, nebulaWitnessTime); err == nil || got != ([32]byte{}) {
		t.Fatalf("expected no authorization for another deployment, got %x, %v", got, err)
	}
}

func directEnrollmentStatus(t *testing.T, seed, bits byte, url string, bucket uint32, previous *StatusObservation) StatusObservation {
	t.Helper()
	var compressed bytes.Buffer
	gzipper := gzip.NewWriter(&compressed)
	if _, err := gzipper.Write([]byte{bits}); err != nil {
		t.Fatal(err)
	}
	if err := gzipper.Close(); err != nil {
		t.Fatal(err)
	}
	var generation uint64
	if previous != nil {
		generation = previous.claim.Generation + 1
	}
	claim := StatusBucketClaim{Issuer: nebulaWitnessIssuer, URL: url, Bucket: bucket, Size: 8,
		IssuedAtMS: nebulaWitnessTime - 1_000, ValidUntilMS: nebulaWitnessTime + 1_000,
		Generation: generation, Compressed: compressed.Bytes()}
	payload, err := claim.Encode()
	if err != nil {
		t.Fatal(err)
	}
	signer, _, keys := fixtureKeys(t, seed)
	env, err := cose.Sign(cose.Sign1, payload, "status-bucket", nil, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := env.Encode()
	if err != nil {
		t.Fatal(err)
	}
	reference := StatusReference{URL: url, Bucket: bucket, Index: 1}
	observation, err := VerifyStatusBucket(wire, nebulaWitnessIssuer, reference, keys.Ed25519, nebulaWitnessTime, previous)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}
