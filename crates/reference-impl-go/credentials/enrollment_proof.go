package credentials

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/binary"
	"strings"
	"unicode/utf8"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	enrollmentProofPurpose = "oid4vci-proof"
	enrollmentProofTag     = "prudent-oid4vci-pop-v1\x00"
	maxEnrollmentNonce     = 4096
	maxEnrollmentProof     = len(enrollmentProofTag) + 8 + maxEnrollmentNonce + maxDIDBytes + 128
)

func enrollmentProofPayload(nonce, issuer string) ([]byte, error) {
	methodAndID, present := strings.CutPrefix(issuer, "did:")
	if !present || !strings.Contains(methodAndID, ":") || len(issuer) > maxDIDBytes || !utf8.ValidString(issuer) {
		return nil, ErrClaim
	}
	if len(nonce) > maxEnrollmentNonce || !utf8.ValidString(nonce) {
		return nil, ErrClaim
	}
	payload := []byte(enrollmentProofTag)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(nonce)))
	payload = append(payload, nonce...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(issuer)))
	return append(payload, issuer...), nil
}

// VerifyEnrollmentProof checks the strict COSE profile and the caller's
// independently selected issuer, nonce and witnessed device signing key.
// The issuer separately binds the four-key thumbprint and consumes the offer.
func VerifyEnrollmentProof(wire []byte, nonce, issuer string, member ed25519.PublicKey) error {
	payload, err := enrollmentProofPayload(nonce, issuer)
	if err != nil {
		return err
	}
	envelope, err := cose.Decode(wire, cose.Sign1, maxEnrollmentProof)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(envelope.Payload, payload) != 1 {
		return ErrClaim
	}
	return envelope.Verify(enrollmentProofPurpose, nil, member, nil)
}
