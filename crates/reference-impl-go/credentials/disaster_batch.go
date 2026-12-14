package credentials

import (
	"crypto/sha256"
	"errors"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	disasterBatchPurpose   = "disaster-batch"
	maxDisasterBatch       = 4 * 1024 * 1024
	maxLoggedDisasterBatch = cose.MaxEnvelope + 2048
	maxDisasterRecord      = maxDisasterEntry + 256
	maxDisasterRecords     = 160
)

var ErrDisasterBatch = errors.New("invalid disaster reconciliation batch")

// DisasterBatch describes an authenticated audit round and its recorded
// issuance IDs. Verification of the batch does not confer admission authority.
type DisasterBatch struct {
	Site           string
	Round          [8]byte
	Opened, Closed uint64
	Head           [32]byte
	IssuanceIDs    [][16]byte
	records        [][]byte
}

func decodeDisasterBatch(payload []byte) (DisasterBatch, error) {
	var batch DisasterBatch
	if len(payload) > maxDisasterBatch {
		return batch, ErrDisasterBatch
	}
	r := claimReader{wire: payload}
	r.exact(5, 8, "disaster_batch")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("type")
	r.key("disaster_batch")
	r.key("round_id")
	r.fixedBytes(batch.Round[:], "round_id")
	r.key("site_did")
	batch.Site = r.text(maxDIDBytes, "site_did")
	r.key("log_entries")
	count := r.head(4, maxDisasterRecords, "log_entries")
	batch.records = make([][]byte, count)
	for i := range batch.records {
		batch.records[i] = r.byteString(maxDisasterRecord, "log_entry")
	}
	r.key("log_head_hash")
	r.fixedBytes(batch.Head[:], "log_head_hash")
	r.key("round_closed_at")
	batch.Closed = r.head(0, math.MaxUint64, "round_closed_at")
	r.key("round_opened_at")
	batch.Opened = r.head(0, math.MaxUint64, "round_opened_at")
	if err := r.finish(); err != nil {
		return DisasterBatch{}, errors.Join(ErrDisasterBatch, err)
	}
	if count < 2 || !validDID(batch.Site) || batch.Opened > batch.Closed {
		return DisasterBatch{}, ErrDisasterBatch
	}
	return batch, nil
}

func (batch DisasterBatch) encode() []byte {
	wire := appendHead(nil, 5, 8)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendText(appendText(wire, "type"), "disaster_batch")
	wire = appendBytes(appendText(wire, "round_id"), batch.Round[:])
	wire = appendText(appendText(wire, "site_did"), batch.Site)
	wire = appendByteStringArray(appendText(wire, "log_entries"), batch.records)
	wire = appendBytes(appendText(wire, "log_head_hash"), batch.Head[:])
	wire = appendHead(appendText(wire, "round_closed_at"), 0, batch.Closed)
	return appendHead(appendText(wire, "round_opened_at"), 0, batch.Opened)
}

// DisasterBatchReceiptReference extracts a candidate reference for lookup in
// independently retained checkpoint state.
func DisasterBatchReceiptReference(wire []byte) (transparency.CheckpointReference, error) {
	logged, err := decodeLoggedHybrid44(wire, maxLoggedDisasterBatch)
	if err != nil {
		return transparency.CheckpointReference{}, err
	}
	return logged.reference(), nil
}

// VerifyLoggedDisasterBatch verifies the pinned Site, exact log inclusion,
// original signed records and their round and issuance bindings.
func VerifyLoggedDisasterBatch(wire []byte, site string, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64) (DisasterBatch, error) {
	logged, err := decodeLoggedHybrid44(wire, maxLoggedDisasterBatch)
	if err != nil {
		return DisasterBatch{}, err
	}
	if !disasterEdPoints(keys.Ed25519[:], logged.envelope.EdSignature) {
		return DisasterBatch{}, ErrDisasterRoot
	}
	if err := logged.envelope.Verify(disasterBatchPurpose, nil, keys.Ed25519[:], keys.MLDSA[:]); err != nil {
		return DisasterBatch{}, err
	}
	if err := logged.verifyReceipt(disasterBatchPurpose, nil, keys, log, receipt, nowMS); err != nil {
		return DisasterBatch{}, err
	}
	batch, err := decodeDisasterBatch(logged.envelope.Payload)
	if err != nil {
		return DisasterBatch{}, err
	}
	if batch.Site != site {
		return DisasterBatch{}, ErrIssuer
	}
	if err := batch.verifyEntries(keys); err != nil {
		return DisasterBatch{}, err
	}
	return batch, nil
}

func (batch *DisasterBatch) verifyEntries(keys KeySet) error {
	previous := disasterGenesis
	timestamp := batch.Opened
	seen := make(map[[16]byte]struct{}, len(batch.records)-2)
	for i, record := range batch.records {
		envelope, err := cose.Decode(record, cose.Sign1, maxDisasterRecord)
		if err != nil {
			return errors.Join(ErrDisasterBatch, err)
		}
		if !disasterEdPoints(keys.Ed25519[:], envelope.EdSignature) {
			return ErrDisasterBatch
		}
		if err := envelope.Verify("disaster-log-entry", nil, keys.Ed25519[:], nil); err != nil {
			return errors.Join(ErrDisasterBatch, err)
		}
		entry, err := decodeDisasterLogEntry(envelope.Payload)
		if err != nil {
			return errors.Join(ErrDisasterBatch, err)
		}
		if entry.seq != uint64(i) || entry.previous != previous || entry.round != batch.Round ||
			entry.timestamp < timestamp || entry.timestamp > batch.Closed {
			return ErrDisasterBatch
		}
		switch i {
		case 0:
			if !entry.isRoundOpen() || entry.timestamp != batch.Opened {
				return ErrDisasterBatch
			}
		case len(batch.records) - 1:
			if entry.kind != "round_close" || len(entry.payload) != 0 || entry.timestamp != batch.Closed {
				return ErrDisasterBatch
			}
		default:
			if err := batch.verifyIssuance(entry, keys, seen); err != nil {
				return err
			}
		}
		previous = sha256.Sum256(envelope.Payload)
		timestamp = entry.timestamp
	}
	if previous != batch.Head {
		return ErrDisasterBatch
	}
	return nil
}

func (batch *DisasterBatch) verifyIssuance(entry disasterLogEntry, keys KeySet, seen map[[16]byte]struct{}) error {
	if entry.kind != "issuance" {
		return ErrDisasterBatch
	}
	auth, err := decodeDisasterAuthorization(entry.payload)
	if err != nil {
		return errors.Join(ErrDisasterBatch, err)
	}
	if auth.Site != batch.Site || auth.Round != entry.round || entry.timestamp < auth.ValidFrom ||
		entry.timestamp >= auth.ValidUntil || auth.ValidUntil-auth.ValidFrom > maxDisasterValidity {
		return ErrDisasterBatch
	}
	if _, exists := seen[auth.ID]; exists {
		return ErrDisasterBatch
	}
	if err := auth.verifySiteRoot(keys); err != nil {
		return err
	}
	seen[auth.ID] = struct{}{}
	batch.IssuanceIDs = append(batch.IssuanceIDs, auth.ID)
	return nil
}
