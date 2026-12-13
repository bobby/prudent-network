// Package credentials independently implements Prudent credential contracts
// for conformance testing.
package credentials

import (
	"errors"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

var ErrThumbprint = errors.New("member public keys do not match the signed thumbprint")

type MemberClaim struct {
	ID           [16]byte
	Issuer       string
	Thumbprint   [32]byte
	Keys         KeySet
	Capabilities []string
	ValidFrom    uint64
	ValidUntil   uint64
	Status       StatusReference
}

// DecodeMemberClaim checks the canonical shape and the four-key binding.
// Call VerifyMember to authenticate the issued claim.
func DecodeMemberClaim(wire []byte) (*MemberClaim, error) {
	if len(wire) > maxClaimBytes {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim MemberClaim
	// All three maps have fixed keys, visited in canonical encoded order.
	r.exact(5, 9, "member")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("vc_id")
	r.fixedBytes(claim.ID[:], "vc_id")
	r.key("issuer")
	claim.Issuer = r.text(maxDIDBytes, "issuer")
	r.key("valid_from")
	claim.ValidFrom = r.head(0, math.MaxUint64, "valid_from")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	claim.Capabilities = r.textArray("capabilities", maxScopes, maxScopeBytes)
	claim.Keys = r.keySet("subject_keys")
	claim.Status = r.statusReference()
	r.key("subject_pubkey_thumbprint")
	r.fixedBytes(claim.Thumbprint[:], "subject_pubkey_thumbprint")
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func (claim *MemberClaim) validate() error {
	if !validDID(claim.Issuer) || !validText(claim.Status.URL, maxURLBytes) || !validScopes(claim.Capabilities) {
		return ErrClaim
	}
	if claim.Keys.Thumbprint() != claim.Thumbprint {
		return ErrThumbprint
	}
	return nil
}

// Encode emits the canonical map authenticated by the member COSE envelope.
func (claim *MemberClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 9)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendBytes(appendText(wire, "vc_id"), claim.ID[:])
	wire = appendText(appendText(wire, "issuer"), claim.Issuer)
	wire = appendHead(appendText(wire, "valid_from"), 0, claim.ValidFrom)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	wire = appendTextArray(wire, "capabilities", claim.Capabilities)
	wire = appendKeySet(wire, "subject_keys", &claim.Keys)
	wire = appendStatusReference(wire, claim.Status)
	wire = appendBytes(appendText(wire, "subject_pubkey_thumbprint"), claim.Thumbprint[:])
	return wire, nil
}

// VerifyMember authenticates the claim with a caller-pinned issuer and checks
// the half-open validity interval. Admission also requires status, subject
// possession, transparency, and any applicable federation policy.
func VerifyMember(wire []byte, issuer string, edPublic, mlPublic []byte, now uint64) (*MemberClaim, error) {
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		return nil, err
	}
	return verifyMemberEnvelope(env, issuer, edPublic, mlPublic, now)
}

func verifyMemberEnvelope(env *cose.Envelope, issuer string, edPublic, mlPublic []byte, now uint64) (*MemberClaim, error) {
	claim, err := DecodeMemberClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if err := verifyClaim(env, "member-vc", issuer, claim.Issuer, edPublic, mlPublic, claim.ValidFrom, claim.ValidUntil, now); err != nil {
		return nil, err
	}
	return claim, nil
}
