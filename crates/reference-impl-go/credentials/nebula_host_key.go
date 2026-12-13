package credentials

import "github.com/bobby/prudent-network/crates/reference-impl-go/cose"

const (
	nebulaHostKeyPurpose    = "nebula-host-key"
	maxNebulaHostProofBytes = 4096
)

func nebulaHostBinding(deployment [32]byte, member KeySet) [64]byte {
	thumbprint := member.Thumbprint()
	var binding [64]byte
	copy(binding[:32], deployment[:])
	copy(binding[32:], thumbprint[:])
	return binding
}

// VerifyNebulaHostKey authenticates the dedicated key under the caller's
// independently verified membership keyset and expected deployment.
func VerifyNebulaHostKey(wire []byte, deployment [32]byte, member KeySet) ([32]byte, error) {
	var empty [32]byte
	if deployment == empty {
		return empty, ErrClaim
	}
	envelope, err := cose.Decode(wire, cose.Hybrid44, maxNebulaHostProofBytes)
	if err != nil {
		return empty, err
	}
	r := claimReader{wire: envelope.Payload}
	var host [32]byte
	r.fixedBytes(host[:], "Nebula host key")
	if err := r.finish(); err != nil {
		return empty, err
	}
	if host == empty || host == member.X25519 {
		return empty, ErrClaim
	}
	binding := nebulaHostBinding(deployment, member)
	if err := envelope.Verify(nebulaHostKeyPurpose, binding[:], member.Ed25519[:], member.MLDSA[:]); err != nil {
		return empty, err
	}
	return host, nil
}
