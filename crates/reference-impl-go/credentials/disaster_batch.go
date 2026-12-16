package credentials

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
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
	return verifyLoggedDisasterBatch(wire, site, keys, log, receipt, nowMS, nil)
}

// VerifyLoggedDisasterBatchScoped authenticates audit evidence for the
// selected deployment.
func VerifyLoggedDisasterBatchScoped(wire []byte, site string, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64, deployment DisasterDeployment) (DisasterBatch, error) {
	binding, err := deployment.binding(site, keys)
	if err != nil {
		return DisasterBatch{}, err
	}
	batch, err := verifyLoggedDisasterBatch(wire, site, keys, log, receipt, nowMS, binding)
	if err == nil && batch.Round != deployment.Round {
		return DisasterBatch{}, ErrDisasterRound
	}
	return batch, err
}

func verifyLoggedDisasterBatch(wire []byte, site string, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64, binding []byte) (DisasterBatch, error) {
	logged, err := decodeLoggedHybrid44(wire, maxLoggedDisasterBatch)
	if err != nil {
		return DisasterBatch{}, err
	}
	if !disasterEdPoints(keys.Ed25519[:], logged.envelope.EdSignature) {
		return DisasterBatch{}, ErrDisasterRoot
	}
	if err := logged.envelope.Verify(disasterBatchPurpose, binding, keys.Ed25519[:], keys.MLDSA[:]); err != nil {
		return DisasterBatch{}, err
	}
	if err := logged.verifyReceipt(disasterBatchPurpose, binding, keys, log, receipt, nowMS); err != nil {
		return DisasterBatch{}, err
	}
	batch, err := decodeDisasterBatch(logged.envelope.Payload)
	if err != nil {
		return DisasterBatch{}, err
	}
	if batch.Site != site {
		return DisasterBatch{}, ErrIssuer
	}
	if err := batch.verifyEntries(keys, binding); err != nil {
		return DisasterBatch{}, err
	}
	return batch, nil
}

// RetainedDisasterRound names the original round and its independently saved prefix.
type RetainedDisasterRound struct {
	Round [8]byte
	Floor DisasterLogFloor
}

// ReconcileLoggedDisasterBatch also requires the exact retained round and
// prefix. The verified checkpoint must remain current at both time bounds.
func ReconcileLoggedDisasterBatch(wire []byte, site string, keys KeySet, retained RetainedDisasterRound,
	log CredentialLogPin, receipt transparency.CheckpointReceipt, now roughtime.Interval) (DisasterBatch, DisasterLogFloor, error) {
	return reconcileLoggedDisasterBatch(wire, site, keys, retained, log, receipt, now, nil)
}

// ReconcileLoggedDisasterBatchScoped also pins the deployment of the retained prefix.
func ReconcileLoggedDisasterBatchScoped(wire []byte, site string, keys KeySet, retained RetainedDisasterRound,
	log CredentialLogPin, receipt transparency.CheckpointReceipt, now roughtime.Interval, deployment DisasterDeployment) (DisasterBatch, DisasterLogFloor, error) {
	if retained.Round != deployment.Round {
		return DisasterBatch{}, DisasterLogFloor{}, ErrDisasterRound
	}
	binding, err := deployment.binding(site, keys)
	if err != nil {
		return DisasterBatch{}, DisasterLogFloor{}, err
	}
	return reconcileLoggedDisasterBatch(wire, site, keys, retained, log, receipt, now, binding)
}

func reconcileLoggedDisasterBatch(wire []byte, site string, keys KeySet, retained RetainedDisasterRound,
	log CredentialLogPin, receipt transparency.CheckpointReceipt, now roughtime.Interval, binding []byte) (DisasterBatch, DisasterLogFloor, error) {
	if retained.Floor.Count == 0 {
		return DisasterBatch{}, DisasterLogFloor{}, ErrDisasterLogFloor
	}
	if now.EarliestMS > now.LatestMS || !receipt.ValidAt(now.LatestMS) {
		return DisasterBatch{}, DisasterLogFloor{}, ErrTime
	}
	batch, err := verifyLoggedDisasterBatch(wire, site, keys, log, receipt, now.EarliestMS, binding)
	if err != nil {
		return DisasterBatch{}, DisasterLogFloor{}, err
	}
	if batch.Round != retained.Round {
		return DisasterBatch{}, DisasterLogFloor{}, ErrDisasterLogFloor
	}
	floor, err := checkDisasterFingerprint(batch.records, site, keys, batch.Round, retained.Floor, binding)
	if err != nil {
		return DisasterBatch{}, DisasterLogFloor{}, err
	}
	if now.EarliestMS < batch.Closed {
		return DisasterBatch{}, DisasterLogFloor{}, ErrDisasterBatch
	}
	return batch, floor, nil
}

func (batch *DisasterBatch) verifyEntries(keys KeySet, binding []byte) error {
	history, err := verifyDisasterRoundLogForIssuance(batch.records, batch.Site, keys, batch.Round, nil, binding)
	if err != nil {
		return err
	}
	if !history.closed || history.opened != batch.Opened || history.timestamp != batch.Closed || history.head != batch.Head {
		return ErrDisasterBatch
	}
	batch.IssuanceIDs = history.issuanceIDs
	return nil
}

type disasterRoundHistory struct {
	head              [32]byte
	opened, timestamp uint64
	closed            bool
	issuanceIDs       [][16]byte
	matchedAt         uint64
	matched           bool
}

func verifyDisasterRoundLogForIssuance(records [][]byte, site string, keys KeySet, round [8]byte,
	authorization, binding []byte) (disasterRoundHistory, error) {
	if len(records) > maxDisasterRecords || !validDID(site) {
		return disasterRoundHistory{}, ErrDisasterBatch
	}
	history := disasterRoundHistory{head: disasterGenesis}
	seen := make(map[[16]byte]struct{}, len(records))
	for i, record := range records {
		envelope, err := cose.Decode(record, cose.Sign1, maxDisasterRecord)
		if err != nil {
			return disasterRoundHistory{}, errors.Join(ErrDisasterBatch, err)
		}
		if !disasterEdPoints(keys.Ed25519[:], envelope.EdSignature) {
			return disasterRoundHistory{}, ErrDisasterBatch
		}
		if err := envelope.Verify("disaster-log-entry", binding, keys.Ed25519[:], nil); err != nil {
			return disasterRoundHistory{}, errors.Join(ErrDisasterBatch, err)
		}
		entry, err := decodeDisasterLogEntry(envelope.Payload)
		if err != nil {
			return disasterRoundHistory{}, errors.Join(ErrDisasterBatch, err)
		}
		if entry.seq != uint64(i) || entry.previous != history.head || entry.round != round ||
			entry.timestamp < history.timestamp || history.closed {
			return disasterRoundHistory{}, ErrDisasterBatch
		}
		switch {
		case i == 0:
			if !entry.isRoundOpen() {
				return disasterRoundHistory{}, ErrDisasterBatch
			}
			history.opened = entry.timestamp
		case entry.kind == "round_close":
			if len(entry.payload) != 0 {
				return disasterRoundHistory{}, ErrDisasterBatch
			}
			history.closed = true
		case entry.kind == "issuance":
			id, err := verifyLoggedDisasterIssuance(entry, site, keys, binding)
			if err != nil {
				return disasterRoundHistory{}, err
			}
			if _, exists := seen[id]; exists {
				return disasterRoundHistory{}, ErrDisasterBatch
			}
			seen[id] = struct{}{}
			history.issuanceIDs = append(history.issuanceIDs, id)
			if bytes.Equal(entry.payload, authorization) {
				history.matched, history.matchedAt = true, entry.timestamp
			}
		default:
			return disasterRoundHistory{}, ErrDisasterBatch
		}
		history.head = sha256.Sum256(envelope.Payload)
		history.timestamp = entry.timestamp
	}
	if !history.closed && len(records) == maxDisasterRecords {
		return disasterRoundHistory{}, ErrDisasterBatch
	}
	return history, nil
}

func verifyLoggedDisasterIssuance(entry disasterLogEntry, site string, keys KeySet, binding []byte) ([16]byte, error) {
	auth, err := decodeDisasterAuthorization(entry.payload)
	if err != nil {
		return [16]byte{}, errors.Join(ErrDisasterBatch, err)
	}
	if auth.Site != site || auth.Round != entry.round || entry.timestamp < auth.ValidFrom ||
		entry.timestamp >= auth.ValidUntil || auth.ValidUntil-auth.ValidFrom > maxDisasterValidity {
		return [16]byte{}, ErrDisasterBatch
	}
	if err := auth.verifySiteRoot(keys, binding); err != nil {
		return [16]byte{}, err
	}
	return auth.ID, nil
}
