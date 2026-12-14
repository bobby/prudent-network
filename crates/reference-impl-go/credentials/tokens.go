package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	racType                = "reaffirmation_credential"
	offerType              = "offline_credential_offer"
	maxRACLifetimeMS       = 24 * 60 * 60 * 1000
	maxOfferPayload        = 48 * 1024
	maxOfferCredential     = 32 * 1024
	maxOfferEnvelope       = maxOfferPayload + 128
	memberCredentialDomain = "prudent-member-credential-v1\x00"
)

type ReaffirmationClaim struct {
	ID               [16]byte
	MemberID         [16]byte
	CredentialDigest [32]byte
	Issuer           string
	IssuedAt         uint64
	ValidUntil       uint64
}

func DecodeReaffirmationClaim(wire []byte) (*ReaffirmationClaim, error) {
	if len(wire) > maxClaimBytes {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim ReaffirmationClaim
	r.exact(5, 8, "reaffirmation")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("type")
	if r.text(len(racType), "type") != racType {
		r.fail("type")
	}
	r.key("rac_id")
	r.fixedBytes(claim.ID[:], "rac_id")
	r.key("issued_at")
	claim.IssuedAt = r.head(0, math.MaxUint64, "issued_at")
	r.key("vc_id_ref")
	r.fixedBytes(claim.MemberID[:], "vc_id_ref")
	r.key("issuer_did")
	claim.Issuer = r.text(maxDIDBytes, "issuer_did")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	r.key("credential_digest")
	r.fixedBytes(claim.CredentialDigest[:], "credential_digest")
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func (claim *ReaffirmationClaim) validate() error {
	if !validDID(claim.Issuer) || claim.IssuedAt >= claim.ValidUntil ||
		claim.ValidUntil-claim.IssuedAt > maxRACLifetimeMS {
		return ErrClaim
	}
	return nil
}

func (claim *ReaffirmationClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 8)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), racType)
	wire = appendBytes(appendText(wire, "rac_id"), claim.ID[:])
	wire = appendHead(appendText(wire, "issued_at"), 0, claim.IssuedAt)
	wire = appendBytes(appendText(wire, "vc_id_ref"), claim.MemberID[:])
	wire = appendText(appendText(wire, "issuer_did"), claim.Issuer)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	return appendBytes(appendText(wire, "credential_digest"), claim.CredentialDigest[:]), nil
}

// VerifyReaffirmation authenticates the token's signed claim. Using it as
// liveness evidence also requires a prior authenticated membership decision.
func VerifyReaffirmation(wire []byte, issuer string, edPublic []byte, now uint64) (*ReaffirmationClaim, error) {
	return verifyReaffirmation(wire, issuer, edPublic, now, nil)
}

// VerifyReaffirmationForAudience authenticates a RAC for the selected deployment.
func VerifyReaffirmationForAudience(wire []byte, issuer string, edPublic []byte, now uint64, audience [32]byte) (*ReaffirmationClaim, error) {
	if audience == ([32]byte{}) {
		return nil, ErrMembershipPolicy
	}
	return verifyReaffirmation(wire, issuer, edPublic, now, audience[:])
}

func verifyReaffirmation(wire []byte, issuer string, edPublic []byte, now uint64, binding []byte) (*ReaffirmationClaim, error) {
	env, err := cose.Decode(wire, cose.Sign1, maxReaffirmationMessage)
	if err != nil {
		return nil, err
	}
	claim, err := DecodeReaffirmationClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if err := verifyClaimContext(env, "reaffirmation", binding, issuer, claim.Issuer, edPublic, nil, claim.IssuedAt, claim.ValidUntil, now); err != nil {
		return nil, err
	}
	return claim, nil
}

// CheckMemberBinding compares the RAC with the exact inner member envelope.
// The caller supplies the already authenticated member's ID and envelope.
func (claim *ReaffirmationClaim) CheckMemberBinding(memberID [16]byte, memberWire []byte) error {
	if len(memberWire) > maxClaimBytes || memberID != claim.MemberID {
		return ErrCredentialReference
	}
	if memberCredentialDigest(memberWire) != claim.CredentialDigest {
		return ErrCredentialReference
	}
	return nil
}

// All callers bound the inner COSE envelope before computing the digest.
func memberCredentialDigest(wire []byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(memberCredentialDomain))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(wire))))
	hash.Write(wire)
	return [32]byte(hash.Sum(nil))
}

type OfflineOfferClaim struct {
	ID         [16]byte
	Issuer     string
	Credential []byte
	ExpiresAt  uint64
}

func DecodeOfflineOfferClaim(wire []byte) (*OfflineOfferClaim, error) {
	if len(wire) > maxOfferPayload {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim OfflineOfferClaim
	r.exact(5, 6, "offline offer")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("type")
	if r.text(len(offerType), "type") != offerType {
		r.fail("type")
	}
	r.key("offer_id")
	r.fixedBytes(claim.ID[:], "offer_id")
	r.key("credential")
	n := r.head(2, maxOfferCredential, "credential")
	claim.Credential = bytes.Clone(r.take(int(n), "credential"))
	r.key("expires_at")
	claim.ExpiresAt = r.head(0, math.MaxUint64, "expires_at")
	r.key("issuer_did")
	claim.Issuer = r.text(maxDIDBytes, "issuer_did")
	if err := r.finish(); err != nil {
		return nil, err
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func (claim *OfflineOfferClaim) validate() error {
	if !validDID(claim.Issuer) || len(claim.Credential) > maxOfferCredential {
		return ErrClaim
	}
	return nil
}

func (claim *OfflineOfferClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 6)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), offerType)
	wire = appendBytes(appendText(wire, "offer_id"), claim.ID[:])
	wire = appendBytes(appendText(wire, "credential"), claim.Credential)
	wire = appendHead(appendText(wire, "expires_at"), 0, claim.ExpiresAt)
	return appendText(appendText(wire, "issuer_did"), claim.Issuer), nil
}

// VerifyOfflineOffer checks the signed delivery claim. Redemption still
// requires a replay check and separate validation of the embedded credential.
func VerifyOfflineOffer(wire []byte, issuer string, edPublic []byte, now uint64) (*OfflineOfferClaim, error) {
	return verifyOfflineOffer(wire, issuer, edPublic, now, nil)
}

// VerifyOfflineOfferForAudience checks the delivery signature against a
// provisioned deployment. The credential and redemption require separate checks.
func VerifyOfflineOfferForAudience(wire []byte, issuer string, edPublic []byte, now uint64, audience [32]byte) (*OfflineOfferClaim, error) {
	if audience == ([32]byte{}) {
		return nil, ErrMembershipPolicy
	}
	return verifyOfflineOffer(wire, issuer, edPublic, now, audience[:])
}

func verifyOfflineOffer(wire []byte, issuer string, edPublic []byte, now uint64, binding []byte) (*OfflineOfferClaim, error) {
	env, err := cose.Decode(wire, cose.Sign1, maxOfferEnvelope)
	if err != nil {
		return nil, err
	}
	claim, err := DecodeOfflineOfferClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if claim.Issuer != issuer {
		return nil, ErrIssuer
	}
	if err := env.Verify("offline-offer", binding, edPublic, nil); err != nil {
		return nil, err
	}
	if now > claim.ExpiresAt {
		return nil, ErrTime
	}
	return claim, nil
}
