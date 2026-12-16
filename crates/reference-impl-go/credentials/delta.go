package credentials

import (
	"errors"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

var ErrCredentialReference = errors.New("claim refers to another member credential")

type CapabilityDeltaClaim struct {
	ID         [16]byte
	MemberID   [16]byte
	Issuer     string
	Added      []string
	Removed    []string
	ValidFrom  uint64
	ValidUntil uint64
	Status     StatusReference
}

func DecodeCapabilityDeltaClaim(wire []byte) (*CapabilityDeltaClaim, error) {
	if len(wire) > maxClaimBytes {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim CapabilityDeltaClaim
	r.exact(5, 9, "capability delta")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("issuer")
	claim.Issuer = r.text(maxDIDBytes, "issuer")
	r.key("delta_id")
	r.fixedBytes(claim.ID[:], "delta_id")
	r.key("vc_id_ref")
	r.fixedBytes(claim.MemberID[:], "vc_id_ref")
	r.key("valid_from")
	claim.ValidFrom = r.head(0, math.MaxUint64, "valid_from")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	claim.Status = r.statusReference()
	claim.Added = r.textArray("added_capabilities", maxScopes, maxScopeBytes)
	claim.Removed = r.textArray("removed_capabilities", maxScopes, maxScopeBytes)
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func (claim *CapabilityDeltaClaim) validate() error {
	if !validDID(claim.Issuer) || !validText(claim.Status.URL, maxURLBytes) ||
		!validScopes(claim.Added) || !validScopes(claim.Removed) {
		return ErrClaim
	}
	return nil
}

func (claim *CapabilityDeltaClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 9)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "issuer"), claim.Issuer)
	wire = appendBytes(appendText(wire, "delta_id"), claim.ID[:])
	wire = appendBytes(appendText(wire, "vc_id_ref"), claim.MemberID[:])
	wire = appendHead(appendText(wire, "valid_from"), 0, claim.ValidFrom)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	wire = appendStatusReference(wire, claim.Status)
	wire = appendTextArray(wire, "added_capabilities", claim.Added)
	return appendTextArray(wire, "removed_capabilities", claim.Removed), nil
}

// VerifyCapabilityDelta authenticates the signed claim for the expected issuer
// and member ID. Application also requires current status and authority checks.
func VerifyCapabilityDelta(wire []byte, issuer string, edPublic, mlPublic []byte, memberID [16]byte, now uint64) (*CapabilityDeltaClaim, error) {
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		return nil, err
	}
	return verifyCapabilityDeltaEnvelope(env, nil, issuer, edPublic, mlPublic, memberID, now)
}

func verifyCapabilityDeltaEnvelope(env *cose.Envelope, binding []byte, issuer string, edPublic, mlPublic []byte, memberID [16]byte, now uint64) (*CapabilityDeltaClaim, error) {
	claim, err := DecodeCapabilityDeltaClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if err := verifyClaimContext(env, "capability-delta", binding, issuer, claim.Issuer, edPublic, mlPublic, claim.ValidFrom, claim.ValidUntil, now); err != nil {
		return nil, err
	}
	if claim.MemberID != memberID {
		return nil, ErrCredentialReference
	}
	return claim, nil
}
