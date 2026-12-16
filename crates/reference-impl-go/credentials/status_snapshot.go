package credentials

import (
	"crypto/ed25519"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	statusSnapshotPurpose  = "status-snapshot"
	statusSnapshotType     = "status_snapshot"
	maxSnapshotBuckets     = 1024
	maxSnapshotProofBytes  = 8192
	maxSnapshotPayload     = 1024 * 1024
	maxSignedSnapshotBytes = maxSnapshotPayload + 4096
)

type SnapshotBucketEntry struct {
	Bucket     uint32
	Frozen     bool
	MerkleRoot [32]byte
	URL        string
}

// StatusSnapshot is the signed index carried by the Site. Authority decisions
// still require the signed bucket, freshness policy, and bounded current time.
type StatusSnapshot struct {
	Issuer         string
	Buckets        []SnapshotBucketEntry
	SnapshotAtMS   uint64
	RoughtimeProof []byte
}

func (s StatusSnapshot) validate() error {
	if !validDID(s.Issuer) || len(s.Buckets) > maxSnapshotBuckets || len(s.RoughtimeProof) > maxSnapshotProofBytes {
		return ErrClaim
	}
	seen := make(map[uint32]struct{}, len(s.Buckets))
	for _, bucket := range s.Buckets {
		if _, duplicate := seen[bucket.Bucket]; duplicate || !validText(bucket.URL, maxURLBytes) {
			return ErrClaim
		}
		seen[bucket.Bucket] = struct{}{}
	}
	return nil
}

func (s StatusSnapshot) Encode() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	wire := appendHead(appendText(appendHead(nil, 5, 6), "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), statusSnapshotType)
	wire = appendHead(appendText(wire, "buckets"), 4, uint64(len(s.Buckets)))
	for _, bucket := range s.Buckets {
		wire = appendText(appendText(appendHead(wire, 5, 4), "url"), bucket.URL)
		wire = appendHead(appendText(wire, "bucket"), 0, uint64(bucket.Bucket))
		wire = appendText(wire, "frozen")
		if bucket.Frozen {
			wire = append(wire, 0xf5)
		} else {
			wire = append(wire, 0xf4)
		}
		wire = appendBytes(appendText(wire, "merkle_root"), bucket.MerkleRoot[:])
	}
	wire = appendText(appendText(wire, "issuer_did"), s.Issuer)
	wire = appendHead(appendText(wire, "snapshot_at"), 0, s.SnapshotAtMS)
	return appendBytes(appendText(wire, "roughtime_proof"), s.RoughtimeProof), nil
}

func DecodeStatusSnapshot(payload []byte) (StatusSnapshot, error) {
	if len(payload) > maxSnapshotPayload {
		return StatusSnapshot{}, ErrClaim
	}
	r := claimReader{wire: payload}
	r.exact(5, 6, "status snapshot")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("type")
	if r.text(len(statusSnapshotType), "type") != statusSnapshotType {
		r.fail("type")
	}
	r.key("buckets")
	count := r.head(4, maxSnapshotBuckets, "buckets")
	snapshot := StatusSnapshot{Buckets: make([]SnapshotBucketEntry, 0, count)}
	for range count {
		r.exact(5, 4, "bucket entry")
		r.key("url")
		var bucket SnapshotBucketEntry
		bucket.URL = r.text(maxURLBytes, "url")
		r.key("bucket")
		bucket.Bucket = uint32(r.head(0, math.MaxUint32, "bucket"))
		r.key("frozen")
		switch r.head(7, 21, "frozen") {
		case 20:
		case 21:
			bucket.Frozen = true
		default:
			r.fail("frozen")
		}
		r.key("merkle_root")
		r.fixedBytes(bucket.MerkleRoot[:], "merkle_root")
		snapshot.Buckets = append(snapshot.Buckets, bucket)
	}
	r.key("issuer_did")
	snapshot.Issuer = r.text(maxDIDBytes, "issuer_did")
	r.key("snapshot_at")
	snapshot.SnapshotAtMS = r.head(0, math.MaxUint64, "snapshot_at")
	r.key("roughtime_proof")
	snapshot.RoughtimeProof = r.byteString(maxSnapshotProofBytes, "roughtime_proof")
	if err := r.finish(); err != nil {
		return StatusSnapshot{}, err
	}
	if err := snapshot.validate(); err != nil {
		return StatusSnapshot{}, err
	}
	return snapshot, nil
}

// VerifyStatusSnapshot authenticates the index under the configured Site pin.
func VerifyStatusSnapshot(wire []byte, issuer string, catalogue StatusCatalogueID, publicKey [32]byte) (StatusSnapshot, error) {
	binding, err := catalogue.bind(issuer)
	if err != nil {
		return StatusSnapshot{}, err
	}
	envelope, err := cose.Decode(wire, cose.Sign1, maxSignedSnapshotBytes)
	if err != nil {
		return StatusSnapshot{}, err
	}
	if err := envelope.Verify(statusSnapshotPurpose, binding[:], publicKey[:], nil); err != nil {
		return StatusSnapshot{}, err
	}
	snapshot, err := DecodeStatusSnapshot(envelope.Payload)
	if err != nil {
		return StatusSnapshot{}, err
	}
	if snapshot.Issuer != issuer {
		return StatusSnapshot{}, ErrIssuer
	}
	return snapshot, nil
}

// SignStatusSnapshot produces deterministic signed conformance fixtures.
func SignStatusSnapshot(snapshot StatusSnapshot, catalogue StatusCatalogueID, key ed25519.PrivateKey) ([]byte, error) {
	binding, err := catalogue.bind(snapshot.Issuer)
	if err != nil {
		return nil, err
	}
	payload, err := snapshot.Encode()
	if err != nil {
		return nil, err
	}
	envelope, err := cose.Sign(cose.Sign1, payload, statusSnapshotPurpose, binding[:], key, nil)
	if err != nil {
		return nil, err
	}
	return envelope.Encode()
}
