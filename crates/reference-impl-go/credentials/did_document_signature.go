package credentials

import (
	"bytes"
	"errors"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	didDocumentPurpose   = "did-document"
	maxDIDCompanionBytes = 96 * 1024
)

var (
	ErrDIDCompanionSize = errors.New("DID document signature envelope exceeds its size limit")
	ErrDIDBodyMismatch  = errors.New("DID document signature does not cover the supplied body")
)

// VerifyDIDDocumentSignature authenticates the exact body under the caller's
// pinned Site key. Site selection, document parsing, and freshness are caller
// responsibilities.
func VerifyDIDDocumentSignature(companion, body []byte, siteKey [32]byte) error {
	if len(companion) > maxDIDCompanionBytes {
		return ErrDIDCompanionSize
	}
	envelope, err := cose.Decode(companion, cose.Sign1, maxDIDCompanionBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(envelope.Payload, body) {
		return ErrDIDBodyMismatch
	}
	return envelope.Verify(didDocumentPurpose, nil, siteKey[:], nil)
}
