package credentials

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	maxStatusEnvelopeBytes   = 96 * 1024
	maxStatusPayloadBytes    = 64 * 1024
	maxStatusCompressedBytes = 32 * 1024
	maxStatusBucketSize      = 1024 * 1024
	maxStatusValidityMS      = 86_400_000
)

var (
	ErrStatusReference = errors.New("status observation differs from the credential reference")
	ErrStatusIndex     = errors.New("status index is outside the signed bucket")
	ErrStatusRollback  = errors.New("status observation would roll back accepted state")
	ErrStatusBitstring = errors.New("invalid status bucket bitstring")
)

// StatusBucketClaim is the signed status-list bucket payload. The compressed
// representation remains part of the signed bytes and determines equality at
// a given generation.
type StatusBucketClaim struct {
	Issuer, URL                          string
	Bucket, Size                         uint32
	Frozen                               bool
	IssuedAtMS, ValidUntilMS, Generation uint64
	Compressed                           []byte
}

func (c StatusBucketClaim) validate() error {
	if !validDID(c.Issuer) || !validText(c.URL, maxURLBytes) ||
		c.Size > maxStatusBucketSize || len(c.Compressed) > maxStatusCompressedBytes {
		return ErrClaim
	}
	if c.ValidUntilMS <= c.IssuedAtMS || c.ValidUntilMS-c.IssuedAtMS > maxStatusValidityMS {
		return ErrTime
	}
	return nil
}

// Encode emits the deterministic status-bucket claim. Gzip validity and exact
// inflated length are checked when an authenticated observation is made.
func (c StatusBucketClaim) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(nil, 5, 10)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendHead(appendText(wire, "size"), 0, uint64(c.Size))
	wire = appendHead(appendText(wire, "bucket"), 0, uint64(c.Bucket))
	wire = appendText(wire, "frozen")
	if c.Frozen {
		wire = append(wire, 0xf5)
	} else {
		wire = append(wire, 0xf4)
	}
	wire = appendBytes(appendText(wire, "bitstring"), c.Compressed)
	wire = appendHead(appendText(wire, "issued_at"), 0, c.IssuedAtMS)
	wire = appendText(appendText(wire, "bucket_url"), c.URL)
	wire = appendHead(appendText(wire, "generation"), 0, c.Generation)
	wire = appendText(appendText(wire, "issuer_did"), c.Issuer)
	return appendHead(appendText(wire, "valid_until"), 0, c.ValidUntilMS), nil
}

// DecodeStatusBucketClaim parses a claim without authenticating it. Compressed
// borrows the input bytes.
func DecodeStatusBucketClaim(wire []byte) (StatusBucketClaim, error) {
	if len(wire) > maxStatusPayloadBytes {
		return StatusBucketClaim{}, ErrClaim
	}
	r := claimReader{wire: wire}
	r.exact(5, 10, "status bucket")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("size")
	var c StatusBucketClaim
	c.Size = uint32(r.head(0, maxStatusBucketSize, "size"))
	r.key("bucket")
	c.Bucket = uint32(r.head(0, math.MaxUint32, "bucket"))
	r.key("frozen")
	switch r.head(7, 21, "frozen") {
	case 20:
	case 21:
		c.Frozen = true
	default:
		r.fail("frozen")
	}
	r.key("bitstring")
	c.Compressed = r.byteString(maxStatusCompressedBytes, "bitstring")
	r.key("issued_at")
	c.IssuedAtMS = r.head(0, math.MaxUint64, "issued_at")
	r.key("bucket_url")
	c.URL = r.text(maxURLBytes, "bucket_url")
	r.key("generation")
	c.Generation = r.head(0, math.MaxUint64, "generation")
	r.key("issuer_did")
	c.Issuer = r.text(maxDIDBytes, "issuer_did")
	r.key("valid_until")
	c.ValidUntilMS = r.head(0, math.MaxUint64, "valid_until")
	if err := r.finish(); err != nil {
		return StatusBucketClaim{}, err
	}
	if err := c.validate(); err != nil {
		return StatusBucketClaim{}, err
	}
	return c, nil
}

func (c StatusBucketClaim) inflate() ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(c.Compressed))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStatusBitstring, err)
	}
	defer reader.Close()
	reader.Multistream(false)
	want := int((c.Size + 7) / 8)
	bits, err := io.ReadAll(io.LimitReader(reader, int64(want)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStatusBitstring, err)
	}
	if len(bits) != want {
		return nil, ErrStatusBitstring
	}
	return bits, nil
}

// StatusObservation contains authenticated, inflated status for one signed
// bucket. Its zero value cannot be used for a status decision.
type StatusObservation struct {
	claim        StatusBucketClaim
	key, digest  [32]byte
	observedAtMS uint64
	bits         []byte
}

// VerifyStatusBucket checks the signature, exact issuer and bucket reference,
// freshness and monotonic publication. Provide the latest accepted
// observation for this bucket as previous. A nil previous is for a first
// observation after trusted provisioning. The caller owns serialized and
// durable retention of the latest observation and its trusted time source.
func VerifyStatusBucket(wire []byte, issuer string, reference StatusReference, key [32]byte,
	nowMS uint64, previous *StatusObservation) (StatusObservation, error) {
	envelope, err := cose.Decode(wire, cose.Sign1, maxStatusEnvelopeBytes)
	if err != nil {
		return StatusObservation{}, err
	}
	claim, err := DecodeStatusBucketClaim(envelope.Payload)
	if err != nil {
		return StatusObservation{}, err
	}
	if err := claim.checkReference(issuer, reference); err != nil {
		return StatusObservation{}, err
	}
	if nowMS < claim.IssuedAtMS || nowMS >= claim.ValidUntilMS {
		return StatusObservation{}, ErrTime
	}
	if err := envelope.Verify("status-bucket", nil, key[:], nil); err != nil {
		return StatusObservation{}, err
	}
	bits, err := claim.inflate()
	if err != nil {
		return StatusObservation{}, err
	}
	// The observation owns the expanded bytes and never retains the caller's
	// compressed input or a reference to mutable envelope data.
	claim.Compressed = nil
	next := StatusObservation{claim: claim, key: key, digest: sha256.Sum256(envelope.Payload),
		observedAtMS: nowMS, bits: bits}
	if previous != nil {
		if err := next.checkAdvance(*previous); err != nil {
			return StatusObservation{}, err
		}
	}
	return next, nil
}

func (c StatusBucketClaim) checkReference(issuer string, reference StatusReference) error {
	if c.Issuer != issuer || c.URL != reference.URL || c.Bucket != reference.Bucket {
		return ErrStatusReference
	}
	if reference.Index >= c.Size {
		return ErrStatusIndex
	}
	return nil
}

func (next StatusObservation) checkAdvance(old StatusObservation) error {
	switch {
	case old.claim.Issuer != next.claim.Issuer || old.claim.URL != next.claim.URL ||
		old.claim.Bucket != next.claim.Bucket || old.key != next.key:
		return ErrStatusReference
	case next.observedAtMS < old.observedAtMS:
		return fmt.Errorf("%w: observation time", ErrStatusRollback)
	case next.claim.Generation < old.claim.Generation:
		return fmt.Errorf("%w: generation", ErrStatusRollback)
	case next.claim.Generation == old.claim.Generation && next.digest != old.digest:
		return fmt.Errorf("%w: same-generation change", ErrStatusRollback)
	case next.claim.IssuedAtMS < old.claim.IssuedAtMS:
		return fmt.Errorf("%w: publication time", ErrStatusRollback)
	case next.claim.Size != old.claim.Size:
		return fmt.Errorf("%w: bucket size", ErrStatusRollback)
	case old.claim.Frozen && !next.claim.Frozen:
		return fmt.Errorf("%w: unfreeze", ErrStatusRollback)
	}
	for i, bits := range old.bits {
		if bits&^next.bits[i] != 0 {
			return fmt.Errorf("%w: cleared revocation", ErrStatusRollback)
		}
	}
	return nil
}

// Revoked checks the exact issuer, bucket and index in an authenticated
// observation. Stale data and clocks older than the observation return an
// error, so only a fresh nil-error result may establish a clear bit.
func (s StatusObservation) Revoked(issuer string, reference StatusReference, nowMS uint64) (bool, error) {
	if err := s.claim.checkReference(issuer, reference); err != nil {
		return false, err
	}
	if nowMS < s.observedAtMS || nowMS >= s.claim.ValidUntilMS {
		return false, ErrTime
	}
	return s.bits[reference.Index/8]&(0x80>>(reference.Index%8)) != 0, nil
}

// revokedWithKey requires the authenticated observation to have used the
// same active signing key as independently selected for this issuer.
func (s StatusObservation) revokedWithKey(issuer string, reference StatusReference, key [32]byte, nowMS uint64) (bool, error) {
	if s.key != key {
		return false, ErrStatusReference
	}
	return s.Revoked(issuer, reference, nowMS)
}
