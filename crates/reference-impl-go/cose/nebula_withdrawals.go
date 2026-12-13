package cose

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"math"
)

const (
	nebulaPurpose         = "nebula-withdrawals"
	MaxNebulaFingerprints = 65536
	maxNebulaPayload      = MaxNebulaFingerprints*32 + 128
	// MaxNebulaWithdrawalBytes bounds the complete signed envelope.
	MaxNebulaWithdrawalBytes = maxNebulaPayload + 4096
)

var errNebulaWithdrawals = errors.New("invalid Nebula withdrawal snapshot")

// NebulaWithdrawals is the authenticated inventory state in ADR-0151.
// Applying it still requires a receiver-local generation and deny-list floor.
type NebulaWithdrawals struct {
	Deployment              [32]byte
	Generation              uint64
	WithdrawnWithoutRecords uint32
	Fingerprints            [][32]byte
}

func (snapshot NebulaWithdrawals) encode() ([]byte, error) {
	if snapshot.Deployment == ([32]byte{}) || snapshot.Generation > math.MaxInt64 ||
		snapshot.WithdrawnWithoutRecords > MaxNebulaFingerprints || len(snapshot.Fingerprints) > MaxNebulaFingerprints {
		return nil, errNebulaWithdrawals
	}
	packed := make([]byte, 0, 32*len(snapshot.Fingerprints))
	for i, fingerprint := range snapshot.Fingerprints {
		if i > 0 && bytes.Compare(snapshot.Fingerprints[i-1][:], fingerprint[:]) >= 0 {
			return nil, errNebulaWithdrawals
		}
		packed = append(packed, fingerprint[:]...)
	}
	out := item([]byte{0xa5, 0, 1, 1}, 0x40, snapshot.Deployment[:])
	out = appendCanonicalUint(append(out, 2), snapshot.Generation)
	out = appendCanonicalUint(append(out, 3), uint64(snapshot.WithdrawnWithoutRecords))
	return item(append(out, 4), 0x40, packed), nil
}

func (r *flatReader) expectHead(major byte) (uint64, error) {
	kind, n, err := r.head()
	if err != nil || kind != major {
		return 0, errNebulaWithdrawals
	}
	return n, nil
}

func decodeNebulaWithdrawals(payload []byte) (NebulaWithdrawals, error) {
	var snapshot NebulaWithdrawals
	if len(payload) > maxNebulaPayload {
		return snapshot, errNebulaWithdrawals
	}
	r := flatReader{wire: payload}
	count, err := r.expectHead(5)
	if err != nil || count != 5 {
		return snapshot, errNebulaWithdrawals
	}
	for field := uint64(0); field < count; field++ {
		key, err := r.expectHead(0)
		if err != nil || key != field {
			return snapshot, errNebulaWithdrawals
		}
		switch field {
		case 0:
			version, err := r.expectHead(0)
			if err != nil || version != 1 {
				return snapshot, errNebulaWithdrawals
			}
		case 1:
			size, err := r.expectHead(2)
			if err != nil || size != 32 || len(r.wire)-r.pos < 32 {
				return snapshot, errNebulaWithdrawals
			}
			copy(snapshot.Deployment[:], r.wire[r.pos:r.pos+32])
			r.pos += 32
			if snapshot.Deployment == ([32]byte{}) {
				return snapshot, errNebulaWithdrawals
			}
		case 2:
			generation, err := r.expectHead(0)
			if err != nil || generation > math.MaxInt64 {
				return snapshot, errNebulaWithdrawals
			}
			snapshot.Generation = generation
		case 3:
			missing, err := r.expectHead(0)
			if err != nil || missing > MaxNebulaFingerprints {
				return snapshot, errNebulaWithdrawals
			}
			snapshot.WithdrawnWithoutRecords = uint32(missing)
		case 4:
			size, err := r.expectHead(2)
			if err != nil || size > MaxNebulaFingerprints*32 || size%32 != 0 || size != uint64(len(r.wire)-r.pos) {
				return snapshot, errNebulaWithdrawals
			}
			snapshot.Fingerprints = make([][32]byte, int(size)/32)
			for i := range snapshot.Fingerprints {
				fingerprint := snapshot.Fingerprints[i][:]
				copy(fingerprint, r.wire[r.pos:r.pos+32])
				r.pos += 32
				if i > 0 && bytes.Compare(snapshot.Fingerprints[i-1][:], fingerprint) >= 0 {
					return snapshot, errNebulaWithdrawals
				}
			}
		}
	}
	return snapshot, nil
}

// SignNebulaWithdrawals produces public conformance witnesses.
func SignNebulaWithdrawals(snapshot NebulaWithdrawals, ed ed25519.PrivateKey, ml *mldsa.PrivateKey) ([]byte, error) {
	payload, err := snapshot.encode()
	if err != nil {
		return nil, err
	}
	envelope, err := Sign(Hybrid44, payload, nebulaPurpose, snapshot.Deployment[:], ed, ml)
	if err != nil {
		return nil, err
	}
	return envelope.Encode()
}

// VerifyNebulaWithdrawals requires both configured publisher keys and the deployment pin.
func VerifyNebulaWithdrawals(wire []byte, deployment [32]byte, ed, ml []byte) (NebulaWithdrawals, error) {
	envelope, err := Decode(wire, Hybrid44, MaxNebulaWithdrawalBytes)
	if err != nil {
		return NebulaWithdrawals{}, err
	}
	if err = envelope.Verify(nebulaPurpose, deployment[:], ed, ml); err != nil {
		return NebulaWithdrawals{}, err
	}
	snapshot, err := decodeNebulaWithdrawals(envelope.Payload)
	if err != nil || snapshot.Deployment != deployment {
		return NebulaWithdrawals{}, errNebulaWithdrawals
	}
	return snapshot, nil
}
