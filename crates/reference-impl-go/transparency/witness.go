package transparency

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"os"
	"path/filepath"
)

// Witness holds only public synthetic conformance material, including test seeds.
type Witness struct {
	Artifact         string `json:"artifact"`
	Purpose          string `json:"purpose"`
	Binding          string `json:"binding"`
	IssuerKeys       string `json:"issuer_keys"`
	IssuerThumbprint string `json:"issuer_thumbprint"`
	LogID            string `json:"log_id"`
	Opening          string `json:"opening"`
	AnchorSeed       string `json:"anchor_seed"`
	Commitment       string `json:"commitment"`
	AnchorPublic     string `json:"anchor_public"`
	AnchorSignature  string `json:"anchor_signature"`
	LeafHash         string `json:"leaf_hash"`
	EntryFile        string `json:"entry"`
	RequestFile      string `json:"request"`
}

func (w Witness) Compute(vectors string) ([64]byte, error) {
	keys, e := hex.DecodeString(w.IssuerKeys)
	if e != nil || len(keys) != 2560 {
		return [64]byte{}, errors.New("invalid witness keyset")
	}
	issuer := sha256.Sum256(keys)
	if hex.EncodeToString(issuer[:]) != w.IssuerThumbprint {
		return [64]byte{}, errors.New("witness issuer context mismatch")
	}
	binding, e := hex.DecodeString(w.Binding)
	if e != nil {
		return [64]byte{}, e
	}
	context, e := cose.ExternalAAD(w.Purpose, binding)
	if e != nil {
		return [64]byte{}, e
	}
	log, e := Hex32(w.LogID)
	if e != nil {
		return [64]byte{}, e
	}
	opening, e := Hex32(w.Opening)
	if e != nil {
		return [64]byte{}, e
	}
	wire, e := os.ReadFile(filepath.Join(vectors, w.Artifact))
	if e != nil {
		return [64]byte{}, e
	}
	return Digest(context, issuer, log, opening, wire)
}
func Hex32(s string) ([32]byte, error) {
	var out [32]byte
	b, e := hex.DecodeString(s)
	if e != nil || len(b) != 32 {
		return out, errors.New("expected 32-byte hex witness")
	}
	copy(out[:], b)
	return out, nil
}
func ReadWitness(path string) (Witness, error) {
	var w Witness
	b, e := os.ReadFile(path)
	if e != nil {
		return w, e
	}
	e = json.Unmarshal(b, &w)
	return w, e
}
