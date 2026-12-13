package credentials

import (
	"errors"
	"math"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const maxGroupSites = 64

var (
	ErrSelfIssued = errors.New("cross-site trust credential names its issuer as subject")
	ErrScope      = errors.New("cross-site capabilities exceed the issuer's authority")
)

type XSiteClaim struct {
	ID           [16]byte
	Issuer       string
	Subject      string
	SubjectKeys  KeySet
	Capabilities []string
	ValidFrom    uint64
	ValidUntil   uint64
	Status       StatusReference
}

func DecodeXSiteClaim(wire []byte) (*XSiteClaim, error) {
	if len(wire) > maxClaimBytes {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim XSiteClaim
	r.exact(5, 9, "cross-site trust")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("tc_id")
	r.fixedBytes(claim.ID[:], "tc_id")
	r.key("issuer")
	claim.Issuer = r.text(maxDIDBytes, "issuer")
	r.key("subject")
	claim.Subject = r.text(maxDIDBytes, "subject")
	r.key("valid_from")
	claim.ValidFrom = r.head(0, math.MaxUint64, "valid_from")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	claim.Status = r.statusReference()
	claim.SubjectKeys = r.keySet("subject_root_pubkeys")
	claim.Capabilities = r.textArray("recognised_capabilities", maxScopes, maxScopeBytes)
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func (claim *XSiteClaim) validate() error {
	if !validDID(claim.Issuer) || !validDID(claim.Subject) ||
		!validText(claim.Status.URL, maxURLBytes) || !validScopes(claim.Capabilities) {
		return ErrClaim
	}
	if claim.Issuer == claim.Subject {
		return ErrSelfIssued
	}
	return nil
}

func (claim *XSiteClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 9)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendBytes(appendText(wire, "tc_id"), claim.ID[:])
	wire = appendText(appendText(wire, "issuer"), claim.Issuer)
	wire = appendText(appendText(wire, "subject"), claim.Subject)
	wire = appendHead(appendText(wire, "valid_from"), 0, claim.ValidFrom)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	wire = appendStatusReference(wire, claim.Status)
	wire = appendKeySet(wire, "subject_root_pubkeys", &claim.SubjectKeys)
	return appendTextArray(wire, "recognised_capabilities", claim.Capabilities), nil
}

// VerifyXSite authenticates one signed link using the caller's expected issuer.
// Chain callers also check continuation, delegated scopes, status, transparency
// and the applicable transitivity policy before using the link.
func VerifyXSite(wire []byte, issuer string, edPublic, mlPublic []byte, now uint64) (*XSiteClaim, error) {
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		return nil, err
	}
	return verifyXSiteEnvelope(env, issuer, edPublic, mlPublic, now)
}

func verifyXSiteEnvelope(env *cose.Envelope, issuer string, edPublic, mlPublic []byte, now uint64) (*XSiteClaim, error) {
	claim, err := DecodeXSiteClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if err := verifyClaim(env, "x-site-trust", issuer, claim.Issuer, edPublic, mlPublic, claim.ValidFrom, claim.ValidUntil, now); err != nil {
		return nil, err
	}
	return claim, nil
}

// CheckScopeCeiling enforces the capability subset for a link whose issuer
// received the supplied scope from the preceding authenticated link.
func (claim *XSiteClaim) CheckScopeCeiling(parent []string) error {
	if !validScopes(parent) || !validScopes(claim.Capabilities) {
		return ErrClaim
	}
	for _, capability := range claim.Capabilities {
		if !slices.Contains(parent, capability) {
			return ErrScope
		}
	}
	return nil
}

type FederationGroupClaim struct {
	ID           [16]byte
	Issuer       string
	MemberSites  []string
	Capabilities []string
	ValidFrom    uint64
	ValidUntil   uint64
	Status       StatusReference
}

func DecodeFederationGroupClaim(wire []byte) (*FederationGroupClaim, error) {
	if len(wire) > maxClaimBytes {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim FederationGroupClaim
	r.exact(5, 8, "federation group")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("issuer")
	claim.Issuer = r.text(maxDIDBytes, "issuer")
	r.key("group_id")
	r.fixedBytes(claim.ID[:], "group_id")
	r.key("valid_from")
	claim.ValidFrom = r.head(0, math.MaxUint64, "valid_from")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	claim.MemberSites = r.textArray("member_sites", maxGroupSites, maxDIDBytes)
	claim.Status = r.statusReference()
	claim.Capabilities = r.textArray("unified_capabilities", maxScopes, maxScopeBytes)
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func (claim *FederationGroupClaim) validate() error {
	if len(claim.MemberSites) == 0 || len(claim.MemberSites) > maxGroupSites || claim.ValidFrom >= claim.ValidUntil ||
		!validDID(claim.Issuer) || !validText(claim.Status.URL, maxURLBytes) || !validScopes(claim.Capabilities) {
		return ErrClaim
	}
	seen := make(map[string]struct{}, len(claim.MemberSites))
	for _, site := range claim.MemberSites {
		if !validDID(site) {
			return ErrClaim
		}
		if _, duplicate := seen[site]; duplicate {
			return ErrClaim
		}
		seen[site] = struct{}{}
	}
	return nil
}

func (claim *FederationGroupClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 8)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "issuer"), claim.Issuer)
	wire = appendBytes(appendText(wire, "group_id"), claim.ID[:])
	wire = appendHead(appendText(wire, "valid_from"), 0, claim.ValidFrom)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	wire = appendTextArray(wire, "member_sites", claim.MemberSites)
	wire = appendStatusReference(wire, claim.Status)
	return appendTextArray(wire, "unified_capabilities", claim.Capabilities), nil
}

// VerifyFederationGroup authenticates one group against the caller's pinned
// administrator. A federation decision also requires status and transparency.
func VerifyFederationGroup(wire []byte, issuer string, edPublic, mlPublic []byte, now uint64) (*FederationGroupClaim, error) {
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		return nil, err
	}
	return verifyFederationGroupEnvelope(env, issuer, edPublic, mlPublic, now)
}

func verifyFederationGroupEnvelope(env *cose.Envelope, issuer string, edPublic, mlPublic []byte, now uint64) (*FederationGroupClaim, error) {
	claim, err := DecodeFederationGroupClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if err := verifyClaim(env, "federation-group", issuer, claim.Issuer, edPublic, mlPublic, claim.ValidFrom, claim.ValidUntil, now); err != nil {
		return nil, err
	}
	return claim, nil
}
