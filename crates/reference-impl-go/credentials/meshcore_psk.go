package credentials

import (
	"crypto/sha256"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const (
	meshCorePurpose       = "meshcore-psk"
	maxMeshCoreValidityMS = 24 * 60 * 60 * 1000
	maxMeshCorePayload    = 4096
	maxMeshCoreEnvelope   = maxMeshCorePayload + 256
)

// MeshCorePskClaim is the authenticated encrypted key carrier. The operator
// provisions the expected rotation independently of this claim.
type MeshCorePskClaim struct {
	Site                  string
	Group                 [16]byte
	Recipient, Rotation   [32]byte
	KEMCiphertext         [1088]byte
	Ciphertext            [48]byte
	Nonce                 [12]byte
	ValidFrom, ValidUntil uint64
}

func meshCoreBinding(site string, group [16]byte, recipient, rotation [32]byte) [112]byte {
	var out [112]byte
	siteHash := sha256.Sum256([]byte(site))
	copy(out[:32], siteHash[:])
	copy(out[32:48], group[:])
	copy(out[48:80], recipient[:])
	copy(out[80:], rotation[:])
	return out
}

// VerifyMeshCorePsk authenticates an encrypted carrier for the configured
// Site, recipient, group and current rotation. It returns only ciphertext.
func VerifyMeshCorePsk(wire []byte, site string, key [32]byte, group [16]byte,
	recipient, rotation [32]byte, now roughtime.Interval) (MeshCorePskClaim, error) {
	if !validDID(site) {
		return MeshCorePskClaim{}, ErrIssuer
	}
	binding := meshCoreBinding(site, group, recipient, rotation)
	env, err := cose.Decode(wire, cose.Sign1, maxMeshCoreEnvelope)
	if err != nil {
		return MeshCorePskClaim{}, err
	}
	if len(env.Payload) > maxMeshCorePayload {
		return MeshCorePskClaim{}, ErrClaim
	}
	if err := env.Verify(meshCorePurpose, binding[:], key[:], nil); err != nil {
		return MeshCorePskClaim{}, err
	}
	r := claimReader{wire: env.Payload}
	r.exact(5, 11, "MeshCore PSK claim")
	r.key("v")
	r.exact(0, 2, "version")
	r.key("type")
	const claimType = "meshcore_psk_distribution"
	if r.text(len(claimType), "type") != claimType {
		r.fail("type")
	}
	var claim MeshCorePskClaim
	r.key("group_id")
	r.fixedBytes(claim.Group[:], "group id")
	r.key("site_did")
	claim.Site = r.text(maxDIDBytes, "site DID")
	r.key("aead_nonce")
	r.fixedBytes(claim.Nonce[:], "AEAD nonce")
	r.key("valid_from")
	claim.ValidFrom = r.head(0, math.MaxUint64, "valid from")
	r.key("rotation_id")
	r.fixedBytes(claim.Rotation[:], "rotation id")
	r.key("valid_until")
	claim.ValidUntil = r.head(0, math.MaxUint64, "valid until")
	r.key("kem_ciphertext")
	r.fixedBytes(claim.KEMCiphertext[:], "KEM ciphertext")
	r.key("aead_ciphertext")
	r.fixedBytes(claim.Ciphertext[:], "AEAD ciphertext")
	r.key("recipient_thumbprint")
	r.fixedBytes(claim.Recipient[:], "recipient thumbprint")
	if err := r.finish(); err != nil {
		return MeshCorePskClaim{}, err
	}

	if claim.Site != site || claim.Group != group || claim.Recipient != recipient || claim.Rotation != rotation {
		return MeshCorePskClaim{}, ErrClaim
	}
	if now.EarliestMS > now.LatestMS || claim.ValidUntil <= claim.ValidFrom ||
		claim.ValidUntil-claim.ValidFrom > maxMeshCoreValidityMS ||
		now.EarliestMS < claim.ValidFrom || now.LatestMS >= claim.ValidUntil {
		return MeshCorePskClaim{}, ErrTime
	}
	return claim, nil
}
