package credentials

import (
	"errors"
	"slices"
)

var ErrDirectNebulaWitness = errors.New("credential does not satisfy the witnessed direct enrollment policy")

// DirectNebulaWitness binds the Site's enrollment decision to the device,
// the required capability and the intended Nebula deployment.
type DirectNebulaWitness struct {
	Issuer          string
	RequiredScope   string
	WitnessedDevice [32]byte
	Deployment      [32]byte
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
	verified, err := v.verifyPresentation(Presentation{Member: member}, nil, sources, nowMS)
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
