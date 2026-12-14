package credentials

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

var ErrDisasterLogFloor = errors.New("disaster log does not contain the retained signed prefix")

// DisasterLogFloor names the exact signed records independently retained
// under ADR-0167. The zero value denotes a newly provisioned empty round.
type DisasterLogFloor struct {
	Count       uint64
	Fingerprint [32]byte
}

// VerifyDisasterLogPrefix authenticates the original signed records, checks
// the independently retained prefix and returns the floor for the available
// log. A valid, longer suffix can be kept without extending any original
// authorization or accepting state from a different Site or round.
func VerifyDisasterLogPrefix(records [][]byte, site string, keys KeySet, round [8]byte,
	floor DisasterLogFloor) (DisasterLogFloor, error) {
	if _, err := verifyDisasterRoundLog(records, site, keys, round); err != nil {
		return DisasterLogFloor{}, err
	}
	return checkDisasterFingerprint(records, site, keys, round, floor)
}

// Call only on original signed records already authenticated as a round.
func checkDisasterFingerprint(records [][]byte, site string, keys KeySet, round [8]byte,
	floor DisasterLogFloor) (DisasterLogFloor, error) {
	count := uint64(len(records))
	if floor.Count > count || (floor.Count == 0 && floor != (DisasterLogFloor{})) {
		return DisasterLogFloor{}, ErrDisasterLogFloor
	}
	if count == 0 {
		return DisasterLogFloor{}, nil
	}

	hash := sha256.New()
	hash.Write([]byte("prudent-disaster-log-recovery-v1\x00"))
	thumbprint := keys.Thumbprint()
	hash.Write(thumbprint[:])
	hash.Write(round[:])
	writeField := func(field []byte) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		hash.Write(length[:])
		hash.Write(field)
	}
	writeField([]byte(site))
	for i, wire := range records {
		writeField(wire)
		if uint64(i+1) == floor.Count && [32]byte(hash.Sum(nil)) != floor.Fingerprint {
			return DisasterLogFloor{}, ErrDisasterLogFloor
		}
	}
	return DisasterLogFloor{Count: count, Fingerprint: [32]byte(hash.Sum(nil))}, nil
}
