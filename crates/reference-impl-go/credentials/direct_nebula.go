package credentials

import (
	"errors"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

var (
	ErrDirectNebulaPolicy  = errors.New("credential does not satisfy the witnessed direct enrollment policy")
	ErrDirectNebulaRevoked = errors.New("member is revoked")
)

// DirectNebulaPolicy is independently configured by the Site operator.
// This conformance verifier checks authorization at one decision time.
type DirectNebulaPolicy struct {
	Issuer          string
	IssuerKeys      KeySet
	LogID           [32]byte
	RequiredScope   string
	WitnessedDevice [32]byte
	Deployment      [32]byte
}

// Verify checks a direct Site-issued enrollment and returns the authorized
// Nebula host key. The caller supplies the latest authenticated status
// observation from its retained history and a receipt for the configured
// log. Certificate lifetime and installation are handled by the consumer.
func (p DirectNebulaPolicy) Verify(member, hostAuthorization []byte, status StatusObservation,
	checkpoint transparency.CheckpointReceipt, nowMS uint64) ([32]byte, error) {
	var empty [32]byte
	claim, err := VerifyLoggedMember(member, p.Issuer, p.IssuerKeys, p.LogID, checkpoint, nowMS)
	if err != nil {
		return empty, err
	}
	if claim.Thumbprint != p.WitnessedDevice || !slices.Contains(claim.Capabilities, p.RequiredScope) {
		return empty, ErrDirectNebulaPolicy
	}
	if status.key != p.IssuerKeys.Ed25519 {
		return empty, ErrStatusReference
	}
	revoked, err := status.Revoked(p.Issuer, claim.Status, nowMS)
	if err != nil {
		return empty, err
	}
	if revoked {
		return empty, ErrDirectNebulaRevoked
	}
	return VerifyNebulaHostKey(hostAuthorization, p.Deployment, claim.Keys)
}
