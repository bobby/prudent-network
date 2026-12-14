package credentials

import (
	"bytes"
	"errors"
	"math"
)

const (
	admissionSnapshotType     = "admission_snapshot"
	maxAdmissionSnapshotBytes = 8 * 1024 * 1024
	maxAdmissionSnapshotItems = 64
	maxSnapshotBucketURLBytes = 512
	maxSnapshotEnvelopeBytes  = 96 * 1024
)

var ErrSnapshotBucketUnavailable = errors.New("snapshot has no unique entry for the bucket URL")

// AdmissionSnapshot is the operator-provisioned file-backed status container.
// Its checkpoint log ID and embedded bucket envelopes require separate
// verification against provisioned trust and retained state.
type AdmissionSnapshot struct {
	LogID        [32]byte
	CapturedAtMS uint64
	Buckets      []AdmissionSnapshotBucket
}

type AdmissionSnapshotBucket struct {
	URL      string
	Envelope []byte
}

// DecodeAdmissionSnapshot reads the closed deterministic snapshot format.
func DecodeAdmissionSnapshot(wire []byte) (AdmissionSnapshot, error) {
	if len(wire) > maxAdmissionSnapshotBytes {
		return AdmissionSnapshot{}, ErrClaim
	}
	var snapshot AdmissionSnapshot
	r := claimReader{wire: wire}
	r.exact(5, 5, "admission snapshot")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("type")
	r.key(admissionSnapshotType)
	r.key("log_id")
	r.fixedBytes(snapshot.LogID[:], "log_id")
	r.key("buckets")
	count := r.head(4, maxAdmissionSnapshotItems, "buckets")
	for range count {
		r.exact(5, 2, "bucket entry")
		r.key("url")
		url := r.text(maxSnapshotBucketURLBytes, "bucket URL")
		r.key("envelope")
		size := r.head(2, maxSnapshotEnvelopeBytes, "bucket envelope")
		if url == "" || size == 0 {
			r.fail("bucket entry")
			break
		}
		envelope := bytes.Clone(r.take(int(size), "bucket envelope"))
		snapshot.Buckets = append(snapshot.Buckets, AdmissionSnapshotBucket{url, envelope})
	}
	r.key("captured_at")
	snapshot.CapturedAtMS = r.head(0, math.MaxUint64, "captured_at")
	if err := r.finish(); err != nil {
		return AdmissionSnapshot{}, err
	}
	return snapshot, nil
}

// Encode preserves bucket order and emits the deterministic file format.
func (snapshot AdmissionSnapshot) Encode() ([]byte, error) {
	if len(snapshot.Buckets) > maxAdmissionSnapshotItems {
		return nil, ErrClaim
	}
	wire := appendHead(appendText(appendHead(nil, 5, 5), "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), admissionSnapshotType)
	wire = appendBytes(appendText(wire, "log_id"), snapshot.LogID[:])
	wire = appendHead(appendText(wire, "buckets"), 4, uint64(len(snapshot.Buckets)))
	for _, bucket := range snapshot.Buckets {
		if bucket.URL == "" || !validText(bucket.URL, maxSnapshotBucketURLBytes) ||
			len(bucket.Envelope) == 0 || len(bucket.Envelope) > maxSnapshotEnvelopeBytes {
			return nil, ErrClaim
		}
		wire = appendText(appendText(appendHead(wire, 5, 2), "url"), bucket.URL)
		wire = appendBytes(appendText(wire, "envelope"), bucket.Envelope)
	}
	return appendHead(appendText(wire, "captured_at"), 0, snapshot.CapturedAtMS), nil
}

// EnvelopeFor selects a single seed without authenticating it. If the file
// repeats this URL, neither entry may be used in verification or refresh.
func (snapshot AdmissionSnapshot) EnvelopeFor(url string) ([]byte, error) {
	if len(snapshot.Buckets) > maxAdmissionSnapshotItems {
		return nil, ErrClaim
	}
	var found []byte
	for _, bucket := range snapshot.Buckets {
		if bucket.URL != url {
			continue
		}
		if found != nil || len(bucket.Envelope) == 0 || len(bucket.Envelope) > maxSnapshotEnvelopeBytes {
			return nil, ErrSnapshotBucketUnavailable
		}
		found = bucket.Envelope
	}
	if found == nil {
		return nil, ErrSnapshotBucketUnavailable
	}
	return bytes.Clone(found), nil
}
