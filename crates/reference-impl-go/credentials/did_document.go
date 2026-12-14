package credentials

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

const maxDIDDocumentBytes = 64 * 1024

var ErrDIDDocument = errors.New("invalid DID discovery document")

// DIDDocument is the parsed Prudent discovery profile. Successful decoding
// gives a caller document data. A caller must separately establish authority.
type DIDDocument struct {
	ID       string
	services []didService
}

type didDocumentWire struct {
	ID                 string                         `json:"id"`
	VerificationMethod didList[didVerificationMethod] `json:"verificationMethod"`
	AssertionMethod    didList[didString]             `json:"assertionMethod"`
	Authentication     didList[didString]             `json:"authentication"`
	KeyAgreement       didList[didString]             `json:"keyAgreement"`
	Service            didList[didService]            `json:"service"`
}

type didVerificationMethod struct {
	ID                 *string `json:"id"`
	Type               *string `json:"type"`
	Controller         *string `json:"controller"`
	PublicKeyMultibase *string `json:"publicKeyMultibase"`
}

type didService struct {
	ID       *string `json:"id"`
	Type     *string `json:"type"`
	Endpoint *string `json:"serviceEndpoint"`
}

type didList[T any] []T

func (list *didList[T]) UnmarshalJSON(data []byte) error {
	if jsontext.Value(data).Kind() != '[' {
		return ErrDIDDocument
	}
	return json.Unmarshal(data, (*[]T)(list))
}

type didString string

func (value *didString) UnmarshalJSON(data []byte) error {
	if jsontext.Value(data).Kind() != '"' {
		return ErrDIDDocument
	}
	return json.Unmarshal(data, (*string)(value))
}

// DecodeDIDDocument matches the bounded Prudent JSON discovery profile.
func DecodeDIDDocument(body []byte) (DIDDocument, error) {
	if len(body) > maxDIDDocumentBytes || jsontext.Value(body).Kind() != '{' {
		return DIDDocument{}, ErrDIDDocument
	}

	// Check container depth and JSON number bounds before decoding the
	// typed fields. The token decoder rejects duplicate names and bad UTF-8.
	decoder := jsontext.NewDecoder(bytes.NewReader(body))
	for {
		token, err := decoder.ReadToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || decoder.StackDepth() >= 128 {
			return DIDDocument{}, ErrDIDDocument
		}
		if token.Kind() == '0' {
			if _, err := token.Float(); err != nil {
				return DIDDocument{}, ErrDIDDocument
			}
		}
	}

	var wire didDocumentWire
	if err := json.Unmarshal(body, &wire); err != nil {
		return DIDDocument{}, fmt.Errorf("%w: %v", ErrDIDDocument, err)
	}
	if wire.ID == "" {
		return DIDDocument{}, ErrDIDDocument
	}
	for _, method := range wire.VerificationMethod {
		if method.ID == nil || method.Type == nil || method.Controller == nil {
			return DIDDocument{}, ErrDIDDocument
		}
	}
	for _, service := range wire.Service {
		if service.ID == nil || service.Type == nil || service.Endpoint == nil {
			return DIDDocument{}, ErrDIDDocument
		}
	}
	return DIDDocument{ID: wire.ID, services: wire.Service}, nil
}

// ServiceEndpoint returns the first endpoint of the requested service type.
func (document DIDDocument) ServiceEndpoint(serviceType string) (string, bool) {
	for _, service := range document.services {
		if *service.Type == serviceType {
			return *service.Endpoint, true
		}
	}
	return "", false
}

// VerifyDIDDiscovery authenticates the exact document and binds its identity
// to the caller's expected Site. The caller selects an acceptable revision.
func VerifyDIDDiscovery(companion, body []byte, expectedSite string, siteKey [32]byte) (DIDDocument, error) {
	if len(body) > maxDIDDocumentBytes {
		return DIDDocument{}, ErrDIDDocument
	}
	if err := VerifyDIDDocumentSignature(companion, body, siteKey); err != nil {
		return DIDDocument{}, err
	}
	document, err := DecodeDIDDocument(body)
	if err != nil {
		return DIDDocument{}, err
	}
	if document.ID != expectedSite {
		return DIDDocument{}, ErrIssuer
	}
	return document, nil
}
