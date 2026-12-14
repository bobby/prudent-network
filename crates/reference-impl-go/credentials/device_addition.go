package credentials

import (
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const (
	deviceAdditionPurpose    = "device-addition"
	deviceAdditionLifetimeMS = 600_000
	maxDeviceAdditionBytes   = 4096
	maxDeviceAdditionPayload = 1024
)

type DeviceAddition struct {
	Member, Device       [32]byte
	Status               StatusReference
	IssuedAt, ValidUntil uint64
}

func (claim DeviceAddition) encode() []byte {
	wire := appendHead(nil, 5, 6)
	wire = appendText(wire, "v")
	wire = append(wire, 1)
	wire = appendBytes(appendText(wire, "device"), claim.Device[:])
	wire = appendBytes(appendText(wire, "member"), claim.Member[:])
	wire = appendHead(appendText(wire, "issued_at"), 0, claim.IssuedAt)
	wire = appendHead(appendText(wire, "valid_until"), 0, claim.ValidUntil)
	return appendStatusReference(wire, claim.Status)
}

// VerifyDeviceAddition verifies the signed approval under the configured
// audience and approving member key set. Issuers must also verify that
// membership and consume the exact target reservation.
func VerifyDeviceAddition(wire []byte, audience [32]byte, keys KeySet, now roughtime.Interval) (DeviceAddition, error) {
	if audience == ([32]byte{}) {
		return DeviceAddition{}, ErrClaim
	}
	env, err := cose.Decode(wire, cose.Hybrid44, maxDeviceAdditionBytes)
	if err != nil {
		return DeviceAddition{}, err
	}
	if len(env.Payload) > maxDeviceAdditionPayload {
		return DeviceAddition{}, ErrClaim
	}
	r := claimReader{wire: env.Payload}
	r.exact(5, 6, "device addition")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("device")
	var claim DeviceAddition
	r.fixedBytes(claim.Device[:], "device")
	r.key("member")
	r.fixedBytes(claim.Member[:], "member digest")
	r.key("issued_at")
	claim.IssuedAt = r.head(0, math.MaxUint64, "issued at")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid until")
	claim.Status = r.statusReference()
	if err := r.finish(); err != nil {
		return DeviceAddition{}, err
	}
	if claim.Status.URL == "" {
		return DeviceAddition{}, ErrClaim
	}
	if now.EarliestMS > now.LatestMS || claim.ValidUntil <= claim.IssuedAt ||
		claim.ValidUntil-claim.IssuedAt > deviceAdditionLifetimeMS ||
		now.EarliestMS < claim.IssuedAt || now.LatestMS >= claim.ValidUntil {
		return DeviceAddition{}, ErrTime
	}
	if err := env.Verify(deviceAdditionPurpose, audience[:], keys.Ed25519[:], keys.MLDSA[:]); err != nil {
		return DeviceAddition{}, err
	}
	return claim, nil
}
