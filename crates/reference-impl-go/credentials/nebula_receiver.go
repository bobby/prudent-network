package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const maxPublisherPinBytes = 8192

var (
	ErrNebulaPublisher = errors.New("invalid or changed Nebula publisher pin")
	ErrNebulaStage     = errors.New("Nebula withdrawal does not match the approved first snapshot")
	ErrNebulaRollback  = errors.New("Nebula withdrawal generation regressed")
	ErrNebulaConflict  = errors.New("Nebula withdrawal conflicts with the retained generation")
	ErrNebulaClear     = errors.New("Nebula withdrawal clears a retained fingerprint")
)

func decodeNebulaPublisher(pin []byte) (KeySet, error) {
	var keys KeySet
	if len(pin) > maxPublisherPinBytes {
		return keys, ErrNebulaPublisher
	}
	reader := claimReader{wire: pin}
	reader.exact(5, 6, "publisher pin")
	reader.key("v")
	reader.exact(0, 1, "publisher version")
	reader.key("mldsa")
	reader.fixedBytes(keys.MLDSA[:], "mldsa")
	reader.key("mlkem")
	reader.fixedBytes(keys.MLKEM[:], "mlkem")
	reader.key("x25519")
	reader.fixedBytes(keys.X25519[:], "x25519")
	reader.key("ed25519")
	reader.fixedBytes(keys.Ed25519[:], "ed25519")
	reader.key("site_did")
	did := reader.text(maxDIDBytes, "site_did")
	if reader.err != nil || reader.pos != len(pin) || !validDID(did) {
		return KeySet{}, ErrNebulaPublisher
	}
	return keys, nil
}

func nebulaPublisherBinding(deployment [32]byte, pin []byte) [32]byte {
	hash := sha256.New()
	hash.Write(deployment[:])
	hash.Write(pin)
	return [32]byte(hash.Sum(nil))
}

// NebulaReceiverInventory models the authenticated target on the signed
// receiver path. Retaining the target and applying it to a running Nebula
// process are responsibilities of the consuming receiver.
type NebulaReceiverInventory struct {
	snapshot cose.NebulaWithdrawals
	binding  [32]byte
}

// StageNebulaReceiver authenticates an independently approved initial snapshot.
func StageNebulaReceiver(wire []byte, approvedDigest, deployment [32]byte, pin []byte) (NebulaReceiverInventory, error) {
	if len(wire) > cose.MaxNebulaWithdrawalBytes || sha256.Sum256(wire) != approvedDigest {
		return NebulaReceiverInventory{}, ErrNebulaStage
	}
	keys, err := decodeNebulaPublisher(pin)
	if err != nil {
		return NebulaReceiverInventory{}, err
	}
	snapshot, err := cose.VerifyNebulaWithdrawals(wire, deployment, keys.Ed25519[:], keys.MLDSA[:])
	if err != nil {
		return NebulaReceiverInventory{}, err
	}
	return NebulaReceiverInventory{snapshot: snapshot, binding: nebulaPublisherBinding(deployment, pin)}, nil
}

// Advance authenticates an update against the retained publication and exact
// publisher/deployment binding. The prior inventory can be reused after a rejection.
func (current NebulaReceiverInventory) Advance(wire []byte, deployment [32]byte, pin []byte) (NebulaReceiverInventory, error) {
	if len(pin) > maxPublisherPinBytes || current.snapshot.Deployment == ([32]byte{}) ||
		nebulaPublisherBinding(deployment, pin) != current.binding {
		return NebulaReceiverInventory{}, ErrNebulaPublisher
	}
	keys, err := decodeNebulaPublisher(pin)
	if err != nil {
		return NebulaReceiverInventory{}, err
	}
	next, err := cose.VerifyNebulaWithdrawals(wire, deployment, keys.Ed25519[:], keys.MLDSA[:])
	if err != nil {
		return NebulaReceiverInventory{}, err
	}
	if next.Generation < current.snapshot.Generation {
		return NebulaReceiverInventory{}, ErrNebulaRollback
	}
	if next.Generation == current.snapshot.Generation {
		if next.WithdrawnWithoutRecords != current.snapshot.WithdrawnWithoutRecords ||
			!slices.Equal(next.Fingerprints, current.snapshot.Fingerprints) {
			return NebulaReceiverInventory{}, ErrNebulaConflict
		}
		return current, nil
	}
	preserved := 0
	previous := current.snapshot.Fingerprints
	for _, fingerprint := range next.Fingerprints {
		if preserved < len(previous) && bytes.Equal(previous[preserved][:], fingerprint[:]) {
			preserved++
		}
	}
	if preserved != len(previous) {
		return NebulaReceiverInventory{}, ErrNebulaClear
	}
	return NebulaReceiverInventory{snapshot: next, binding: current.binding}, nil
}

// Snapshot returns a copy with the complete managed deny list. A nonzero
// WithdrawnWithoutRecords means the issuance inventory is incomplete.
func (current NebulaReceiverInventory) Snapshot() cose.NebulaWithdrawals {
	snapshot := current.snapshot
	snapshot.Fingerprints = slices.Clone(snapshot.Fingerprints)
	return snapshot
}

// PublisherBinding returns the digest used in the Python receiver's receipts.
func (current NebulaReceiverInventory) PublisherBinding() [32]byte {
	return current.binding
}

// InventoryDigest hashes the compact, sorted-key JSON of the receiver target.
// String fields are fixed-size lowercase hex, so the encoding is ASCII.
func (current NebulaReceiverInventory) InventoryDigest() [32]byte {
	type pki struct {
		Blocklist []string `json:"blocklist"`
	}
	target := struct {
		Generation              uint64 `json:"generation"`
		PKI                     pki    `json:"pki"`
		WithdrawnWithoutRecords uint32 `json:"withdrawn_subjects_without_records"`
	}{
		Generation:              current.snapshot.Generation,
		PKI:                     pki{Blocklist: make([]string, 0, len(current.snapshot.Fingerprints))},
		WithdrawnWithoutRecords: current.snapshot.WithdrawnWithoutRecords,
	}
	for _, fingerprint := range current.snapshot.Fingerprints {
		target.PKI.Blocklist = append(target.PKI.Blocklist, hex.EncodeToString(fingerprint[:]))
	}
	encoded, _ := json.Marshal(target)
	return sha256.Sum256(encoded)
}
