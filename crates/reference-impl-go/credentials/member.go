// Package credentials independently implements Prudent credential contracts
// for conformance testing.
package credentials

import (
	"crypto/sha256"
	"errors"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"golang.org/x/text/unicode/norm"
)

const (
	maxClaimBytes = 64 * 1024
	maxDIDBytes   = 256
	maxURLBytes   = 512
	maxScopeBytes = 256
	maxScopes     = 64
)

var (
	ErrClaim      = errors.New("invalid member credential claim")
	ErrThumbprint = errors.New("member public keys do not match the signed thumbprint")
	ErrIssuer     = errors.New("member credential has another issuer")
	ErrTime       = errors.New("member credential is outside its validity interval")
)

type KeySet struct {
	Ed25519 [32]byte
	MLDSA   [1312]byte
	X25519  [32]byte
	MLKEM   [1184]byte
}

func (k *KeySet) Thumbprint() [32]byte {
	hash := sha256.New()
	hash.Write(k.Ed25519[:])
	hash.Write(k.MLDSA[:])
	hash.Write(k.X25519[:])
	hash.Write(k.MLKEM[:])
	return [32]byte(hash.Sum(nil))
}

type StatusReference struct {
	URL    string
	Bucket uint32
	Index  uint32
}

type MemberClaim struct {
	ID           [16]byte
	Issuer       string
	Thumbprint   [32]byte
	Keys         KeySet
	Capabilities []string
	ValidFrom    uint64
	ValidUntil   uint64
	Status       StatusReference
}

// DecodeMemberClaim checks the canonical shape and the four-key binding.
// Call VerifyMember to authenticate the issued claim.
func DecodeMemberClaim(wire []byte) (*MemberClaim, error) {
	if len(wire) > maxClaimBytes {
		return nil, ErrClaim
	}
	r := claimReader{wire: wire}
	var claim MemberClaim
	// All three maps have fixed keys, visited in canonical encoded order.
	r.exact(5, 9, "member")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("vc_id")
	r.fixedBytes(claim.ID[:], "vc_id")
	r.key("issuer")
	claim.Issuer = r.text(maxDIDBytes, "issuer")
	r.key("valid_from")
	claim.ValidFrom = r.head(0, math.MaxUint64, "valid_from")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid_until")
	r.key("capabilities")
	count := r.head(4, maxScopes, "capabilities")
	for range count {
		claim.Capabilities = append(claim.Capabilities, r.text(maxScopeBytes, "capabilities"))
	}
	r.key("subject_keys")
	r.exact(5, 4, "subject_keys")
	r.key("mldsa")
	r.fixedBytes(claim.Keys.MLDSA[:], "mldsa")
	r.key("mlkem")
	r.fixedBytes(claim.Keys.MLKEM[:], "mlkem")
	r.key("x25519")
	r.fixedBytes(claim.Keys.X25519[:], "x25519")
	r.key("ed25519")
	r.fixedBytes(claim.Keys.Ed25519[:], "ed25519")
	r.key("status_list_ref")
	r.exact(5, 3, "status_list_ref")
	r.key("bucket")
	claim.Status.Bucket = uint32(r.head(0, math.MaxUint32, "bucket"))
	r.key("bucket_url")
	claim.Status.URL = r.text(maxURLBytes, "bucket_url")
	r.key("bucket_index")
	claim.Status.Index = uint32(r.head(0, math.MaxUint32, "bucket_index"))
	r.key("subject_pubkey_thumbprint")
	r.fixedBytes(claim.Thumbprint[:], "subject_pubkey_thumbprint")
	if r.err != nil {
		return nil, r.err
	}
	if r.pos != len(wire) {
		return nil, ErrClaim
	}
	if err := claim.validate(); err != nil {
		return nil, err
	}
	return &claim, nil
}

func validText(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && norm.NFC.IsNormalString(value)
}

func validScope(scope string) bool {
	if scope == "" || !validText(scope, maxScopeBytes) {
		return false
	}
	if rest, namespaced := strings.CutPrefix(scope, "site:"); namespaced {
		domain, name, ok := strings.Cut(rest, "/")
		return ok && domain != "" && name != ""
	}
	for _, c := range scope {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (claim *MemberClaim) validate() error {
	method, ok := strings.CutPrefix(claim.Issuer, "did:")
	if !ok || !strings.Contains(method, ":") || !validText(claim.Issuer, maxDIDBytes) ||
		!validText(claim.Status.URL, maxURLBytes) || len(claim.Capabilities) > maxScopes {
		return ErrClaim
	}
	for _, scope := range claim.Capabilities {
		if !validScope(scope) {
			return ErrClaim
		}
	}
	if claim.Keys.Thumbprint() != claim.Thumbprint {
		return ErrThumbprint
	}
	return nil
}

// Encode emits the canonical map authenticated by the member COSE envelope.
func (claim *MemberClaim) Encode() ([]byte, error) {
	if err := claim.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 9)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendBytes(appendText(wire, "vc_id"), claim.ID[:])
	wire = appendText(appendText(wire, "issuer"), claim.Issuer)
	wire = appendHead(appendText(wire, "valid_from"), 0, claim.ValidFrom)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	wire = appendHead(appendText(wire, "capabilities"), 4, uint64(len(claim.Capabilities)))
	for _, scope := range claim.Capabilities {
		wire = appendText(wire, scope)
	}
	wire = appendHead(appendText(wire, "subject_keys"), 5, 4)
	wire = appendBytes(appendText(wire, "mldsa"), claim.Keys.MLDSA[:])
	wire = appendBytes(appendText(wire, "mlkem"), claim.Keys.MLKEM[:])
	wire = appendBytes(appendText(wire, "x25519"), claim.Keys.X25519[:])
	wire = appendBytes(appendText(wire, "ed25519"), claim.Keys.Ed25519[:])
	wire = appendHead(appendText(wire, "status_list_ref"), 5, 3)
	wire = appendHead(appendText(wire, "bucket"), 0, uint64(claim.Status.Bucket))
	wire = appendText(appendText(wire, "bucket_url"), claim.Status.URL)
	wire = appendHead(appendText(wire, "bucket_index"), 0, uint64(claim.Status.Index))
	wire = appendBytes(appendText(wire, "subject_pubkey_thumbprint"), claim.Thumbprint[:])
	return wire, nil
}

// VerifyMember authenticates the claim with a caller-pinned issuer and checks
// the half-open validity interval. Admission also requires status, subject
// possession, transparency, and any applicable federation policy.
func VerifyMember(wire []byte, issuer string, edPublic, mlPublic []byte, now uint64) (*MemberClaim, error) {
	env, err := cose.Decode(wire, cose.Hybrid44, maxClaimBytes)
	if err != nil {
		return nil, err
	}
	claim, err := DecodeMemberClaim(env.Payload)
	if err != nil {
		return nil, err
	}
	if claim.Issuer != issuer {
		return nil, ErrIssuer
	}
	if err := env.Verify("member-vc", nil, edPublic, mlPublic); err != nil {
		return nil, err
	}
	if now < claim.ValidFrom || now >= claim.ValidUntil {
		return nil, ErrTime
	}
	return claim, nil
}
