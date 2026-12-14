package credentials

import (
	"bytes"
	"crypto/sha256"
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
	ErrDIDRevision      = errors.New("DID document does not match the approved revision")
)

func didDocumentBinding(site string, keys KeySet) ([64]byte, error) {
	var binding [64]byte
	if _, err := siteDIDURL(site); err != nil {
		return binding, err
	}
	scope := sha256.Sum256([]byte(site))
	root := keys.Thumbprint()
	copy(binding[:32], scope[:])
	copy(binding[32:], root[:])
	return binding, nil
}

// VerifyDIDDiscovery authenticates offline discovery data under the provisioned
// Site and current full root pin. approvedRevision is the independently
// retained SHA-256 of the expected JSON body.
func VerifyDIDDiscovery(companion, body []byte, site string, keys KeySet, approvedRevision [32]byte) (DIDDocument, error) {
	if len(companion) > maxDIDCompanionBytes {
		return DIDDocument{}, ErrDIDCompanionSize
	}
	if len(body) > maxDIDDocumentBytes {
		return DIDDocument{}, ErrDIDDocument
	}
	envelope, err := cose.Decode(companion, cose.Sign1, maxDIDCompanionBytes)
	if err != nil {
		return DIDDocument{}, err
	}
	if !bytes.Equal(envelope.Payload, body) {
		return DIDDocument{}, ErrDIDBodyMismatch
	}
	if sha256.Sum256(body) != approvedRevision {
		return DIDDocument{}, ErrDIDRevision
	}
	binding, err := didDocumentBinding(site, keys)
	if err != nil {
		return DIDDocument{}, err
	}
	if err := envelope.Verify(didDocumentPurpose, binding[:], keys.Ed25519[:], nil); err != nil {
		return DIDDocument{}, err
	}
	document, err := DecodeDIDDocument(body)
	if err != nil {
		return DIDDocument{}, err
	}
	if document.ID != site {
		return DIDDocument{}, ErrIssuer
	}
	return document, nil
}
