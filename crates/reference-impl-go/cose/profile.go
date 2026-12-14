// Package cose implements only Prudent's strict RFC 9052 profile (ADR-0090).
// It has no Rust, coset, PQClean, or third-party CBOR dependency. This is an
// independent conformance implementation, not yet a credential authorization peer.
package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
)

type Scheme string

const (
	Hybrid44    Scheme = "hybrid44"
	Hybrid65    Scheme = "hybrid65"
	Sign1       Scheme = "sign1"
	MaxPayload         = 4 * 1024 * 1024
	MaxEnvelope        = MaxPayload + 4096
	MaxBinding         = 1024
)

var (
	bodyHeader   = []byte("\xa1\x03\x78\x18application/octet-stream")
	edHeader     = []byte{0xa1, 0x01, 0x32}
	ml44Header   = []byte{0xa1, 0x01, 0x38, 0x2f}
	ml65Header   = []byte{0xa1, 0x01, 0x38, 0x30}
	sign1Header  = []byte("\xa2\x01\x32\x03\x78\x18application/octet-stream")
	errProfile   = errors.New("unsupported or malformed COSE profile")
	errSignature = errors.New("COSE signature verification failed")
)

// Envelope is structurally accepted only; Verify is mandatory before use.
type Envelope struct {
	Scheme                            Scheme
	Payload, EdSignature, MLSignature []byte
}

func parameters(s Scheme) ([]byte, int, mldsa.Parameters, error) {
	switch s {
	case Hybrid44:
		return ml44Header, mldsa.MLDSA44SignatureSize, mldsa.MLDSA44(), nil
	case Hybrid65:
		return ml65Header, mldsa.MLDSA65SignatureSize, mldsa.MLDSA65(), nil
	case Sign1:
		return nil, 0, mldsa.Parameters{}, nil
	default:
		return nil, 0, mldsa.Parameters{}, errProfile
	}
}

// Context is selected by the receiving operation, never extracted from wire data.
func ExternalAAD(purpose string, binding []byte) ([]byte, error) {
	switch purpose {
	case "oid4vci-proof", "device-addition", "device-rotation", "reaffirmation-challenge", "member-vc", "x-site-trust",
		"federation-group", "capability-delta", "reaffirmation", "offline-offer",
		"meshcore-psk", "status-bucket", "status-snapshot", "status-mutation",
		"did-document", "disaster-officer-set", "disaster-log-entry", "disaster-batch",
		"root-announcement", "peer-advertisement", "bootstrap-list", "l2-boot-nonce",
		"l2-group-epoch", "l2-pairwise-init", "l2-pairwise-response", "tls-key-delegation", "nebula-withdrawals", "nebula-host-key",
		"site-root-successor", "site-root-predecessor", "site-root-recovery":
	default:
		return nil, errProfile
	}
	if len(binding) > MaxBinding {
		return nil, errProfile
	}
	out := []byte("prudent-cose-v1\x00")
	out = binary.BigEndian.AppendUint64(out, uint64(len(purpose)))
	out = append(out, purpose...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(binding)))
	return append(out, binding...), nil
}

// A nonrecursive fixed-shape parser bounds lengths before any allocation. It
// accepts only shortest definite bstr lengths and literal profile structures.
type reader struct {
	data []byte
	pos  int
}

func (r *reader) literal(b byte) bool {
	if r.pos >= len(r.data) || r.data[r.pos] != b {
		return false
	}
	r.pos++
	return true
}
func (r *reader) bstr() ([]byte, error) {
	if r.pos >= len(r.data) {
		return nil, errProfile
	}
	b := r.data[r.pos]
	r.pos++
	if b>>5 != 2 {
		return nil, errProfile
	}
	ai := b & 31
	n := uint64(ai)
	if ai >= 24 {
		var width int
		switch ai {
		case 24:
			width = 1
		case 25:
			width = 2
		case 26:
			width = 4
		default:
			return nil, errProfile
		}
		if len(r.data)-r.pos < width {
			return nil, errProfile
		}
		n = 0
		for _, v := range r.data[r.pos : r.pos+width] {
			n = n<<8 | uint64(v)
		}
		r.pos += width
		if (width == 1 && n < 24) || (width == 2 && n <= 255) || (width == 4 && n <= 65535) {
			return nil, errProfile
		}
	}
	if n > MaxPayload || n > uint64(len(r.data)-r.pos) {
		return nil, errProfile
	}
	out := r.data[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}
func (r *reader) header(expected []byte) bool {
	got, e := r.bstr()
	return e == nil && bytes.Equal(got, expected)
}
func (r *reader) signature(header []byte, length int) ([]byte, error) {
	if !r.literal(0x83) || !r.header(header) || !r.literal(0xa0) {
		return nil, errProfile
	}
	b, e := r.bstr()
	if e != nil || len(b) != length {
		return nil, errProfile
	}
	return b, nil
}
func Decode(wire []byte, scheme Scheme, maxBytes int) (*Envelope, error) {
	mlHeader, mlLen, _, err := parameters(scheme)
	if err != nil {
		return nil, err
	}
	if maxBytes < 0 || len(wire) > maxBytes || len(wire) > MaxEnvelope {
		return nil, errProfile
	}
	r := reader{data: wire}
	header := bodyHeader
	if scheme == Sign1 {
		header = sign1Header
	}
	if !r.literal(0x84) || !r.header(header) || !r.literal(0xa0) {
		return nil, errProfile
	}
	payload, err := r.bstr()
	if err != nil {
		return nil, err
	}
	env := &Envelope{Scheme: scheme, Payload: payload}
	if scheme == Sign1 {
		env.EdSignature, err = r.bstr()
		if len(env.EdSignature) != ed25519.SignatureSize {
			return nil, errProfile
		}
	} else {
		if !r.literal(0x82) {
			return nil, errProfile
		}
		env.EdSignature, err = r.signature(edHeader, ed25519.SignatureSize)
		if err != nil {
			return nil, err
		}
		env.MLSignature, err = r.signature(mlHeader, mlLen)
	}
	if err != nil || r.pos != len(wire) {
		return nil, errProfile
	}
	return env, nil
}
func item(out []byte, major byte, data []byte) []byte {
	n := len(data)
	switch {
	case n < 24:
		out = append(out, major|byte(n))
	case n <= 255:
		out = append(out, major|24, byte(n))
	case n <= 65535:
		out = append(out, major|25)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	default:
		out = append(out, major|26)
		out = binary.BigEndian.AppendUint32(out, uint32(n))
	}
	return append(out, data...)
}

// RFC 9052 section 4.4: per-signature protected headers are authenticated.
func input(scheme Scheme, header, externalAAD, payload []byte) []byte {
	var out []byte
	if scheme == Sign1 {
		out = append(out, 0x84)
		out = item(out, 0x60, []byte("Signature1"))
		out = item(out, 0x40, sign1Header)
	} else {
		out = append(out, 0x85)
		out = item(out, 0x60, []byte("Signature"))
		out = item(out, 0x40, bodyHeader)
		out = item(out, 0x40, header)
	}
	out = item(out, 0x40, externalAAD)
	return item(out, 0x40, payload)
}
func (e *Envelope) Encode() ([]byte, error) {
	mlHeader, mlLen, _, err := parameters(e.Scheme)
	if err != nil {
		return nil, err
	}
	if len(e.Payload) > MaxPayload || len(e.EdSignature) != ed25519.SignatureSize || len(e.MLSignature) != mlLen {
		return nil, errProfile
	}
	header := bodyHeader
	if e.Scheme == Sign1 {
		header = sign1Header
	}
	out := item([]byte{0x84}, 0x40, header)
	out = append(out, 0xa0)
	out = item(out, 0x40, e.Payload)
	if e.Scheme == Sign1 {
		return item(out, 0x40, e.EdSignature), nil
	}
	out = append(out, 0x82, 0x83)
	out = item(out, 0x40, edHeader)
	out = append(out, 0xa0)
	out = item(out, 0x40, e.EdSignature)
	out = append(out, 0x83)
	out = item(out, 0x40, mlHeader)
	out = append(out, 0xa0)
	return item(out, 0x40, e.MLSignature), nil
}
func (e *Envelope) Verify(purpose string, binding, edPublic, mlPublic []byte) error {
	header, mlLen, params, err := parameters(e.Scheme)
	if err != nil {
		return err
	}
	external, err := ExternalAAD(purpose, binding)
	if err != nil {
		return err
	}
	if len(e.Payload) > MaxPayload || len(edPublic) != ed25519.PublicKeySize || len(e.EdSignature) != ed25519.SignatureSize || len(e.MLSignature) != mlLen {
		return errProfile
	}
	edOK := ed25519.Verify(edPublic, input(e.Scheme, edHeader, external, e.Payload), e.EdSignature)
	mlOK := true
	if e.Scheme != Sign1 {
		pk, err := mldsa.NewPublicKey(params, mlPublic)
		if err != nil {
			return err
		}
		mlOK = mldsa.Verify(pk, input(e.Scheme, header, external, e.Payload), e.MLSignature, nil) == nil
	}
	if !edOK || !mlOK {
		return errSignature
	}
	return nil
}

// Sign creates deterministic public test fixtures; callers own private-key erasure.
func Sign(scheme Scheme, payload []byte, purpose string, binding []byte, ed ed25519.PrivateKey, ml *mldsa.PrivateKey) (*Envelope, error) {
	header, _, params, err := parameters(scheme)
	if err != nil {
		return nil, err
	}
	external, err := ExternalAAD(purpose, binding)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxPayload || len(ed) != ed25519.PrivateKeySize {
		return nil, errProfile
	}
	e := &Envelope{Scheme: scheme, Payload: payload}
	e.EdSignature = ed25519.Sign(ed, input(scheme, edHeader, external, payload))
	if scheme != Sign1 {
		if ml == nil || ml.PublicKey().Parameters() != params {
			return nil, errProfile
		}
		e.MLSignature, err = ml.SignDeterministic(input(scheme, header, external, payload), nil)
	}
	return e, err
}
