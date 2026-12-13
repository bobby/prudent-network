package credentials

import (
	"bytes"
	"compress/gzip"
	"errors"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

func TestDirectNebulaEnrollmentWitness(t *testing.T) {
	member, head := memberWithAuthenticatedCheckpoint(t)
	checkpoint := head.Receipt()
	_, _, issuer := fixtureKeys(t, 0x96)
	memberEd, memberML, memberKeys := fixtureKeys(t, 0x94)
	policy := DirectNebulaPolicy{
		Issuer: loggedMemberIssuer, IssuerKeys: issuer, LogID: head.Floor().LogID,
		WitnessedDevice: memberKeys.Thumbprint(), RequiredScope: "mesh.peer",
		Deployment: repeatedBytes32(0x31),
	}
	host := repeatedBytes32(0x32)
	binding := nebulaHostBinding(policy.Deployment, memberKeys)
	envelope, err := cose.Sign(cose.Hybrid44, appendBytes(nil, host[:]), nebulaHostKeyPurpose, binding[:], memberEd, memberML)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}

	clear := directEnrollmentStatus(t, 0x96, 0, "https://d.example/status/0.cbor", 0, nil)
	got, err := policy.Verify(member, authorization, clear, checkpoint, loggedMemberTime)
	if err != nil || got != host {
		t.Fatalf("authorized host differs from the exported key: %x, %v", got, err)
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
		{"missing status", StatusObservation{}, loggedMemberTime, ErrStatusReference},
		{"wrong issuer key for status", wrongKey, loggedMemberTime, ErrStatusReference},
		{"wrong status bucket", wrongBucket, loggedMemberTime, ErrStatusReference},
		{"stale status", clear, loggedMemberTime + 1_000, ErrTime},
		{"revoked current member", revoked, loggedMemberTime, ErrDirectNebulaRevoked},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := policy.Verify(member, authorization, test.status, checkpoint, test.nowMS)
			if !errors.Is(err, test.want) || got != ([32]byte{}) {
				t.Fatalf("expected no authorization and %v, got %x, %v", test.want, got, err)
			}
		})
	}

	wrongWitness := policy
	wrongWitness.WitnessedDevice[31] ^= 1
	if got, err := wrongWitness.Verify(member, authorization, clear, checkpoint, loggedMemberTime); !errors.Is(err, ErrDirectNebulaPolicy) || got != ([32]byte{}) {
		t.Fatalf("expected no authorization for a different witness, got %x, %v", got, err)
	}
	missingScope := policy
	missingScope.RequiredScope = "mesh.gateway"
	if got, err := missingScope.Verify(member, authorization, clear, checkpoint, loggedMemberTime); !errors.Is(err, ErrDirectNebulaPolicy) || got != ([32]byte{}) {
		t.Fatalf("expected no authorization without the required scope, got %x, %v", got, err)
	}
	wrongDeployment := policy
	wrongDeployment.Deployment[31] ^= 1
	if got, err := wrongDeployment.Verify(member, authorization, clear, checkpoint, loggedMemberTime); err == nil || got != ([32]byte{}) {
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
	claim := StatusBucketClaim{Issuer: loggedMemberIssuer, URL: url, Bucket: bucket, Size: 8,
		IssuedAtMS: loggedMemberTime - 1_000, ValidUntilMS: loggedMemberTime + 1_000,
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
	observation, err := VerifyStatusBucket(wire, loggedMemberIssuer, reference, keys.Ed25519, loggedMemberTime, previous)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}
