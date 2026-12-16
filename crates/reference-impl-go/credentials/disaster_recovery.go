package credentials

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"

	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

var (
	ErrDisasterLogFloor = errors.New("disaster log does not contain the retained signed prefix")
	ErrDisasterClosed   = errors.New("the recovered disaster round is closed")
	ErrDisasterIssuance = errors.New("the exact issuance is absent from the recovered disaster round")
	ErrDisasterScope    = errors.New("recovered disaster authorization grants no local peer access")
)

// RecoveredDisasterPeer describes local peer admission for a single decision.
// It never conveys the other capabilities on the original authorization.
type RecoveredDisasterPeer struct {
	Site       string
	Thumbprint [32]byte
}

// VerifyRecoveredDisasterPeer checks peer eligibility against a recovered
// round and its independently held floor. A close denies admission even if
// the signed grant's time window remains open. Callers must
// supply the full current recovered log and recheck decisions as it advances.
func VerifyRecoveredDisasterPeer(wire, roster []byte, records [][]byte, retained RetainedDisasterRound,
	site string, keys KeySet, now roughtime.Interval) (RecoveredDisasterPeer, error) {
	return verifyRecoveredDisasterPeer(wire, roster, records, retained, site, keys, now, nil)
}

// VerifyRecoveredDisasterPeerScoped requires the original deployment and retained prefix.
func VerifyRecoveredDisasterPeerScoped(wire, roster []byte, records [][]byte, retained RetainedDisasterRound,
	site string, keys KeySet, now roughtime.Interval, deployment DisasterDeployment) (RecoveredDisasterPeer, error) {
	if retained.Round != deployment.Round {
		return RecoveredDisasterPeer{}, ErrDisasterRound
	}
	binding, err := deployment.binding(site, keys)
	if err != nil {
		return RecoveredDisasterPeer{}, err
	}
	return verifyRecoveredDisasterPeer(wire, roster, records, retained, site, keys, now, binding)
}

func verifyRecoveredDisasterPeer(wire, roster []byte, records [][]byte, retained RetainedDisasterRound,
	site string, keys KeySet, now roughtime.Interval, binding []byte) (RecoveredDisasterPeer, error) {
	if len(wire) == 0 || len(wire) > maxDisasterAuthorization || retained.Floor.Count == 0 {
		return RecoveredDisasterPeer{}, ErrDisasterIssuance
	}
	history, err := verifyDisasterRoundLogForIssuance(records, site, keys, retained.Round, wire, binding)
	if err != nil {
		return RecoveredDisasterPeer{}, err
	}
	if _, err := checkDisasterFingerprint(records, site, keys, retained.Round, retained.Floor, binding); err != nil {
		return RecoveredDisasterPeer{}, err
	}
	if history.closed {
		return RecoveredDisasterPeer{}, ErrDisasterClosed
	}
	if !history.matched || history.matchedAt > now.EarliestMS {
		return RecoveredDisasterPeer{}, ErrDisasterIssuance
	}
	auth, err := verifyDisasterAuthorization(wire, roster, records[0], site, keys, now, binding)
	if err != nil {
		return RecoveredDisasterPeer{}, err
	}
	if !slices.Contains(auth.Capabilities, "mesh.peer") {
		return RecoveredDisasterPeer{}, ErrDisasterScope
	}
	return RecoveredDisasterPeer{Site: auth.Site, Thumbprint: auth.Thumbprint}, nil
}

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
	return verifyDisasterLogPrefix(records, site, keys, round, floor, nil)
}

// VerifyDisasterLogPrefixScoped authenticates records in the selected deployment.
func VerifyDisasterLogPrefixScoped(records [][]byte, site string, keys KeySet, round [8]byte,
	floor DisasterLogFloor, deployment DisasterDeployment) (DisasterLogFloor, error) {
	if round != deployment.Round {
		return DisasterLogFloor{}, ErrDisasterRound
	}
	binding, err := deployment.binding(site, keys)
	if err != nil {
		return DisasterLogFloor{}, err
	}
	return verifyDisasterLogPrefix(records, site, keys, round, floor, binding)
}

func verifyDisasterLogPrefix(records [][]byte, site string, keys KeySet, round [8]byte,
	floor DisasterLogFloor, binding []byte) (DisasterLogFloor, error) {
	if _, err := verifyDisasterRoundLogForIssuance(records, site, keys, round, nil, binding); err != nil {
		return DisasterLogFloor{}, err
	}
	return checkDisasterFingerprint(records, site, keys, round, floor, binding)
}

// Call only on original signed records already authenticated as a round.
func checkDisasterFingerprint(records [][]byte, site string, keys KeySet, round [8]byte,
	floor DisasterLogFloor, binding []byte) (DisasterLogFloor, error) {
	count := uint64(len(records))
	if floor.Count > count || (floor.Count == 0 && floor != (DisasterLogFloor{})) {
		return DisasterLogFloor{}, ErrDisasterLogFloor
	}
	if count == 0 {
		return DisasterLogFloor{}, nil
	}

	hash := sha256.New()
	writeField := func(field []byte) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		hash.Write(length[:])
		hash.Write(field)
	}
	if len(binding) == 0 {
		hash.Write([]byte("prudent-disaster-log-recovery-v1\x00"))
	} else {
		hash.Write([]byte("prudent-disaster-log-recovery-v2\x00"))
		writeField(binding)
	}
	thumbprint := keys.Thumbprint()
	hash.Write(thumbprint[:])
	hash.Write(round[:])
	writeField([]byte(site))
	for i, wire := range records {
		writeField(wire)
		if uint64(i+1) == floor.Count && [32]byte(hash.Sum(nil)) != floor.Fingerprint {
			return DisasterLogFloor{}, ErrDisasterLogFloor
		}
	}
	return DisasterLogFloor{Count: count, Fingerprint: [32]byte(hash.Sum(nil))}, nil
}
