//go:build linux || darwin

package credentials

import (
	"errors"
	"math"
)

const (
	maxStatusHistoryIdentity = 1024
	maxStatusHistoryMetadata = 4096
	maxStatusHistoryRecord   = 100 * 1024
	maxStatusHistoryBuckets  = 1024
	maxStatusHistoryInflated = 16 * 1024 * 1024
	maxStatusHistoryFile     = 64 * 1024 * 1024
)

var ErrStatusHistory = errors.New("invalid protected status history")

type statusHistoryMetadata struct {
	id              [32]byte
	timeFloor       uint64
	count, inflated uint32
}

func (m statusHistoryMetadata) encode() []byte {
	wire := appendHead(nil, 5, 6)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), "status-history")
	wire = appendHead(appendText(wire, "count"), 0, uint64(m.count))
	wire = appendBytes(appendText(wire, "store_id"), m.id[:])
	wire = appendHead(appendText(wire, "time_floor"), 0, m.timeFloor)
	return appendHead(appendText(wire, "inflated_bytes"), 0, uint64(m.inflated))
}

func decodeStatusHistoryMetadata(wire []byte) (statusHistoryMetadata, error) {
	if len(wire) > maxStatusHistoryMetadata {
		return statusHistoryMetadata{}, ErrStatusHistory
	}
	r := claimReader{wire: wire}
	r.exact(5, 6, "metadata")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("type")
	r.key("status-history")
	r.key("count")
	meta := statusHistoryMetadata{count: uint32(r.head(0, maxStatusHistoryBuckets, "count"))}
	r.key("store_id")
	r.fixedBytes(meta.id[:], "store ID")
	r.key("time_floor")
	meta.timeFloor = r.head(0, math.MaxUint64, "time floor")
	r.key("inflated_bytes")
	meta.inflated = uint32(r.head(0, maxStatusHistoryInflated, "inflated count"))
	if err := r.finish(); err != nil {
		return statusHistoryMetadata{}, err
	}
	if meta.id == ([32]byte{}) {
		return statusHistoryMetadata{}, ErrStatusHistory
	}
	return meta, nil
}

func statusHistoryIdentity(issuer string, reference StatusReference) []byte {
	wire := appendText(appendHead(nil, 4, 3), issuer)
	wire = appendText(wire, reference.URL)
	return appendHead(wire, 0, uint64(reference.Bucket))
}

func decodeStatusHistoryIdentity(wire []byte) (string, StatusReference, error) {
	if len(wire) > maxStatusHistoryIdentity {
		return "", StatusReference{}, ErrStatusHistory
	}
	r := claimReader{wire: wire}
	r.exact(4, 3, "status identity")
	issuer := r.text(maxDIDBytes, "issuer")
	ref := StatusReference{URL: r.text(maxURLBytes, "URL"), Bucket: uint32(r.head(0, math.MaxUint32, "bucket"))}
	if !validDID(issuer) {
		r.fail("issuer")
	}
	return issuer, ref, r.finish()
}

func encodeStatusHistoryRecord(key [32]byte, observedAt uint64, envelope []byte) []byte {
	wire := appendHead(nil, 5, 5)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), "status-observation")
	wire = appendBytes(appendText(wire, "envelope"), envelope)
	wire = appendHead(appendText(wire, "observed_at"), 0, observedAt)
	return appendBytes(appendText(wire, "root_ed25519"), key[:])
}

type statusHistoryRecord struct {
	key        [32]byte
	observedAt uint64
	envelope   []byte
}

func decodeStatusHistoryRecord(wire []byte) (statusHistoryRecord, error) {
	if len(wire) > maxStatusHistoryRecord {
		return statusHistoryRecord{}, ErrStatusHistory
	}
	r := claimReader{wire: wire}
	r.exact(5, 5, "observation record")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("type")
	r.key("status-observation")
	r.key("envelope")
	row := statusHistoryRecord{envelope: r.byteString(maxStatusEnvelopeBytes, "envelope")}
	r.key("observed_at")
	row.observedAt = r.head(0, math.MaxUint64, "observation time")
	r.key("root_ed25519")
	r.fixedBytes(row.key[:], "root key")
	return row, r.finish()
}
