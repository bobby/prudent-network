// Package transparency is an independent ADR-0091 conformance implementation.
// No credential authorization or deployment key store is provided here.
package transparency

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
)

const MaxArtifact = 4*1024*1024 + 4096
const MaxContext = 1152

func Digest(context []byte, issuer, log, opening [32]byte, artifact []byte) ([64]byte, error) {
	if len(context) > MaxContext || len(artifact) == 0 || len(artifact) > MaxArtifact {
		return [64]byte{}, errors.New("commitment input exceeds budget")
	}
	h := sha512.New()
	h.Write([]byte("prudent-transparency-v1\x00"))
	for _, field := range [][]byte{context, issuer[:], log[:], opening[:], artifact} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(field)))
		h.Write(n[:])
		h.Write(field)
	}
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

type Anchor struct {
	Public    [32]byte
	Signature [64]byte
}

func Sign(digest [64]byte, seed [32]byte) (Anchor, error) {
	key := ed25519.NewKeyFromSeed(seed[:])
	sig, err := key.Sign(nil, digest[:], &ed25519.Options{Hash: crypto.SHA512})
	if err != nil {
		return Anchor{}, err
	}
	var a Anchor
	copy(a.Public[:], key.Public().(ed25519.PublicKey))
	copy(a.Signature[:], sig)
	return a, nil
}
func (a Anchor) Verify(digest [64]byte) error {
	return ed25519.VerifyWithOptions(a.Public[:], digest[:], a.Signature[:], &ed25519.Options{Hash: crypto.SHA512})
}
func (a Anchor) signatureObject() (map[string]any, error) {
	spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(a.Public[:]))
	if err != nil {
		return nil, err
	}
	return map[string]any{"content": base64.StdEncoding.EncodeToString(a.Signature[:]), "verifier": map[string]any{"keyDetails": "PKIX_ED25519_PH", "publicKey": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(spki)}}}, nil
}

// All keys/values are ASCII constants and base64. encoding/json sorts map keys,
// so it agrees with RFC 8785 for this deliberately fixed JSON vocabulary.
func (a Anchor) Entry(digest [64]byte) ([]byte, error) {
	sig, err := a.signatureObject()
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"apiVersion": "0.0.2", "kind": "hashedrekord", "spec": map[string]any{"hashedRekordV002": map[string]any{"data": map[string]any{"algorithm": "SHA2_512", "digest": base64.StdEncoding.EncodeToString(digest[:])}, "signature": sig}}})
}
func (a Anchor) Request(digest [64]byte) ([]byte, error) {
	sig, err := a.signatureObject()
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"hashedRekordRequestV002": map[string]any{"digest": base64.StdEncoding.EncodeToString(digest[:]), "signature": sig}})
}
func Leaf(entry []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(entry)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
