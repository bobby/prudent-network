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
	ErrClaim  = errors.New("invalid credential claim")
	ErrIssuer = errors.New("credential has another issuer")
	ErrTime   = errors.New("credential is outside its validity interval")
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

func validDID(did string) bool {
	method, ok := strings.CutPrefix(did, "did:")
	return ok && strings.Contains(method, ":") && validText(did, maxDIDBytes)
}

func validScopes(scopes []string) bool {
	if len(scopes) > maxScopes {
		return false
	}
	for _, scope := range scopes {
		if !validScope(scope) {
			return false
		}
	}
	return true
}

func (r *claimReader) textArray(key string, maxCount, maxBytes int) []string {
	r.key(key)
	count := r.head(4, uint64(maxCount), key)
	var values []string
	for range count {
		values = append(values, r.text(maxBytes, key))
	}
	return values
}

func appendTextArray(wire []byte, key string, values []string) []byte {
	wire = appendHead(appendText(wire, key), 4, uint64(len(values)))
	for _, value := range values {
		wire = appendText(wire, value)
	}
	return wire
}

func (r *claimReader) keySet(key string) KeySet {
	var keys KeySet
	r.key(key)
	r.exact(5, 4, key)
	r.key("mldsa")
	r.fixedBytes(keys.MLDSA[:], "mldsa")
	r.key("mlkem")
	r.fixedBytes(keys.MLKEM[:], "mlkem")
	r.key("x25519")
	r.fixedBytes(keys.X25519[:], "x25519")
	r.key("ed25519")
	r.fixedBytes(keys.Ed25519[:], "ed25519")
	return keys
}

func appendKeySet(wire []byte, key string, keys *KeySet) []byte {
	wire = appendHead(appendText(wire, key), 5, 4)
	wire = appendBytes(appendText(wire, "mldsa"), keys.MLDSA[:])
	wire = appendBytes(appendText(wire, "mlkem"), keys.MLKEM[:])
	wire = appendBytes(appendText(wire, "x25519"), keys.X25519[:])
	return appendBytes(appendText(wire, "ed25519"), keys.Ed25519[:])
}

func (r *claimReader) statusReference() StatusReference {
	r.key("status_list_ref")
	r.exact(5, 3, "status_list_ref")
	r.key("bucket")
	bucket := uint32(r.head(0, math.MaxUint32, "bucket"))
	r.key("bucket_url")
	url := r.text(maxURLBytes, "bucket_url")
	r.key("bucket_index")
	index := uint32(r.head(0, math.MaxUint32, "bucket_index"))
	return StatusReference{URL: url, Bucket: bucket, Index: index}
}

func appendStatusReference(wire []byte, ref StatusReference) []byte {
	wire = appendHead(appendText(wire, "status_list_ref"), 5, 3)
	wire = appendHead(appendText(wire, "bucket"), 0, uint64(ref.Bucket))
	wire = appendText(appendText(wire, "bucket_url"), ref.URL)
	return appendHead(appendText(wire, "bucket_index"), 0, uint64(ref.Index))
}

func (r *claimReader) finish() error {
	if r.pos != len(r.wire) {
		r.fail("trailing data")
	}
	return r.err
}

func verifyClaim(env *cose.Envelope, purpose, expectedIssuer, signedIssuer string, edPublic, mlPublic []byte, from, until, now uint64) error {
	return verifyClaimContext(env, purpose, nil, expectedIssuer, signedIssuer, edPublic, mlPublic, from, until, now)
}

func verifyClaimContext(env *cose.Envelope, purpose string, binding []byte, expectedIssuer, signedIssuer string, edPublic, mlPublic []byte, from, until, now uint64) error {
	if expectedIssuer != signedIssuer {
		return ErrIssuer
	}
	if err := env.Verify(purpose, binding, edPublic, mlPublic); err != nil {
		return err
	}
	if now < from || now >= until {
		return ErrTime
	}
	return nil
}
