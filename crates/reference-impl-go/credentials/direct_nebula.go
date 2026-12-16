package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
)

var ErrDirectNebulaWitness = errors.New("credential does not satisfy the witnessed direct enrollment policy")

// DirectNebulaWitness binds the Site's enrollment decision to the device,
// the required capability and the intended Nebula deployment.
type DirectNebulaWitness struct {
	Issuer                   string
	RequiredScope            string
	WitnessedDevice          [32]byte
	Deployment               [32]byte
	DeltaSet                 NebulaDeltaSet
	ExpectedDeltaFingerprint [32]byte
	// MaxAuthorityAgeMS bounds each status observation and the Delta approval independently.
	// Zero uses the ordinary signed validity and one-day approval ceilings.
	MaxAuthorityAgeMS uint64
}

// NebulaDeltaSet is the issuing Site's ordered list of active logged Deltas.
// The expected fingerprint comes through a separate trusted operator channel.
type NebulaDeltaSet struct {
	IssuedAtMS, ValidUntilMS uint64
	Bundles                  [][]byte
}

// Fingerprint implements ADR-0168. It does not confer membership.
func (d NebulaDeltaSet) Fingerprint(deployment [32]byte, member []byte) ([32]byte, error) {
	if deployment == [32]byte{} || len(d.Bundles) > maxPresentedDeltas || len(member) > maxCarrierCredential ||
		d.ValidUntilMS <= d.IssuedAtMS || d.ValidUntilMS-d.IssuedAtMS > maxStatusValidityMS {
		return [32]byte{}, ErrDirectNebulaWitness
	}
	if _, err := decodeLoggedHybrid44(member, maxCarrierCredential); err != nil {
		return [32]byte{}, err
	}
	digest := sha256.New()
	digest.Write([]byte("prudent-nebula-delta-set-v1\x00"))
	field := func(data []byte) {
		digest.Write(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
		digest.Write(data)
	}
	field(deployment[:])
	field(member)
	field(binary.BigEndian.AppendUint64(nil, d.IssuedAtMS))
	field(binary.BigEndian.AppendUint64(nil, d.ValidUntilMS))
	remaining := maxCarrierBytes - len(member)
	seen := make(map[[16]byte]bool)
	for _, wire := range d.Bundles {
		if len(wire) > remaining {
			return [32]byte{}, errCarrierBounds
		}
		remaining -= len(wire)
		logged, err := decodeLoggedHybrid44(wire, maxCarrierCredential)
		if err != nil {
			return [32]byte{}, err
		}
		delta, err := DecodeCapabilityDeltaClaim(logged.envelope.Payload)
		if err != nil || seen[delta.ID] {
			return [32]byte{}, ErrDirectNebulaWitness
		}
		seen[delta.ID] = true
		field(wire)
	}
	return [32]byte(digest.Sum(nil)), nil
}

// VerifyDirectNebulaEnrollment verifies a direct Site-issued credential
// through the shared membership verifier, then authenticates the witnessed
// device's deployment-bound host key. Certificate installation and renewal
// still need the consumer's normal operational checks.
func (v *MembershipVerifier) VerifyDirectNebulaEnrollment(member, hostAuthorization []byte,
	witness DirectNebulaWitness, sources MembershipSources, nowMS uint64) ([32]byte, error) {
	if v == nil || v.audience == nil || *v.audience != witness.Deployment {
		return [32]byte{}, ErrDirectNebulaWitness
	}
	set := witness.DeltaSet
	digest, err := set.Fingerprint(witness.Deployment, member)
	if err != nil || digest != witness.ExpectedDeltaFingerprint || nowMS < set.IssuedAtMS || nowMS >= set.ValidUntilMS {
		return [32]byte{}, ErrDirectNebulaWitness
	}
	if age := witness.MaxAuthorityAgeMS; age != 0 {
		if age > maxStatusValidityMS || nowMS-set.IssuedAtMS >= age {
			return [32]byte{}, ErrDirectNebulaWitness
		}
		sources.maxStatusAgeMS = age
	}
	// Freeze the bounded inputs before calling the caller's receipt and status sources.
	deltas := make([][]byte, len(set.Bundles))
	for i, wire := range set.Bundles {
		deltas[i] = bytes.Clone(wire)
	}
	verified, err := v.verifyPresentation(Presentation{Member: member}, deltas, sources, nowMS)
	if err != nil {
		return [32]byte{}, err
	}
	claim := verified.Member
	if claim.Issuer != witness.Issuer || claim.Thumbprint != witness.WitnessedDevice ||
		!slices.Contains(verified.Scopes, witness.RequiredScope) {
		return [32]byte{}, ErrDirectNebulaWitness
	}
	host, err := VerifyNebulaHostKey(hostAuthorization, witness.Deployment, claim.Keys)
	if err != nil {
		return [32]byte{}, err
	}
	if err := verified.CheckTime(nowMS); err != nil {
		return [32]byte{}, err
	}
	return host, nil
}
