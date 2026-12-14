package credentials

import (
	"crypto/ed25519"
	"crypto/sha256"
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
	return verifyEnrollmentProof(wire, nonce, issuer, nil, member)
}

// VerifyDeploymentEnrollmentProof checks the proof against a provisioned
// canonical issuer base URL, the approved audience and the witnessed device.
func VerifyDeploymentEnrollmentProof(wire []byte, nonce, issuer, issuerBase string, audience, device [32]byte, member ed25519.PublicKey) error {
	binding, err := deploymentEnrollmentProofBinding(issuerBase, audience, device)
	if err != nil {
		return err
	}
	return verifyEnrollmentProof(wire, nonce, issuer, binding[:], member)
}

func deploymentEnrollmentProofBinding(issuerBase string, audience, device [32]byte) ([96]byte, error) {
	var binding [96]byte
	if audience == ([32]byte{}) || len(issuerBase) > 1024 || !strings.HasPrefix(issuerBase, "https://") || !strings.HasSuffix(issuerBase, "/") {
		return binding, ErrClaim
	}
	digest := sha256.Sum256([]byte(issuerBase))
	copy(binding[:32], audience[:])
	copy(binding[32:64], device[:])
	copy(binding[64:], digest[:])
	return binding, nil
}

func verifyEnrollmentProof(wire []byte, nonce, issuer string, binding []byte, member ed25519.PublicKey) error {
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
	return envelope.Verify(enrollmentProofPurpose, binding, member, nil)
}
