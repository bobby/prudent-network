package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	maxRootTransitionClaim  = 4 * 1024
	maxRootTransitionBundle = 64 * 1024
	maxRootSuccessor        = 12 * 1024
	maxRootApproval         = 4096
	maxRootApprovers        = 16
	rootKeysSize            = 32 + 1312 + 32 + 1184
	scheduledRootTransition = 1
	recoveryRootTransition  = 2
)

var errRootTransition = errors.New("invalid Site root transition or authority")

// SiteRootTransition is a parsed claim. Its successor has no authority until
// the bundle is verified against local authority and log state.
type SiteRootTransition struct {
	Issuer                        string
	Scope, PriorEvent, PolicyID   [32]byte
	PriorEpoch, SuccessorEpoch    uint64
	Successor                     KeySet
	Kind, CutoverMS, ValidUntilMS uint64
}

func (c SiteRootTransition) validate() error {
	if !validDID(c.Issuer) || c.PriorEpoch == 0 || c.PriorEpoch == math.MaxUint64 ||
		c.SuccessorEpoch != c.PriorEpoch+1 || c.CutoverMS >= c.ValidUntilMS ||
		(c.Kind != scheduledRootTransition && c.Kind != recoveryRootTransition) {
		return errRootTransition
	}
	return nil
}

func rootKeyBytes(keys KeySet) []byte {
	wire := make([]byte, 0, rootKeysSize)
	wire = append(wire, keys.Ed25519[:]...)
	wire = append(wire, keys.MLDSA[:]...)
	wire = append(wire, keys.X25519[:]...)
	return append(wire, keys.MLKEM[:]...)
}

func (c SiteRootTransition) Encode() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	wire := appendText([]byte{0xab, 0, 1, 1}, c.Issuer)
	wire = appendBytes(append(wire, 2), c.Scope[:])
	wire = appendHead(append(wire, 3), 0, c.PriorEpoch)
	wire = appendBytes(append(wire, 4), c.PriorEvent[:])
	wire = appendHead(append(wire, 5), 0, c.SuccessorEpoch)
	wire = appendBytes(append(wire, 6), rootKeyBytes(c.Successor))
	wire = appendBytes(append(wire, 7), c.PolicyID[:])
	wire = appendHead(append(wire, 8), 0, c.Kind)
	wire = appendHead(append(wire, 9), 0, c.CutoverMS)
	return appendHead(append(wire, 10), 0, c.ValidUntilMS), nil
}

func DecodeSiteRootTransition(wire []byte) (SiteRootTransition, error) {
	if len(wire) > maxRootTransitionClaim {
		return SiteRootTransition{}, errRootTransition
	}
	r := claimReader{wire: wire}
	r.versionedMap(11, "Site root transition")
	var claim SiteRootTransition
	r.exact(0, 1, "issuer")
	claim.Issuer = r.text(maxDIDBytes, "issuer")
	r.exact(0, 2, "scope")
	r.fixedBytes(claim.Scope[:], "scope")
	r.exact(0, 3, "prior epoch")
	claim.PriorEpoch = r.head(0, math.MaxUint64, "prior epoch")
	r.exact(0, 4, "prior event")
	r.fixedBytes(claim.PriorEvent[:], "prior event")
	r.exact(0, 5, "successor epoch")
	claim.SuccessorEpoch = r.head(0, math.MaxUint64, "successor epoch")
	r.exact(0, 6, "successor keys")
	r.exact(2, rootKeysSize, "successor keys")
	copy(claim.Successor.Ed25519[:], r.take(32, "Ed25519"))
	copy(claim.Successor.MLDSA[:], r.take(1312, "ML-DSA"))
	copy(claim.Successor.X25519[:], r.take(32, "X25519"))
	copy(claim.Successor.MLKEM[:], r.take(1184, "ML-KEM"))
	r.exact(0, 7, "recovery policy")
	r.fixedBytes(claim.PolicyID[:], "recovery policy")
	r.exact(0, 8, "kind")
	claim.Kind = r.head(0, recoveryRootTransition, "kind")
	r.exact(0, 9, "cutover")
	claim.CutoverMS = r.head(0, math.MaxUint64, "cutover")
	r.exact(0, 10, "deadline")
	claim.ValidUntilMS = r.head(0, math.MaxUint64, "deadline")
	if err := r.finish(); err != nil {
		return SiteRootTransition{}, err
	}
	if err := claim.validate(); err != nil {
		return SiteRootTransition{}, err
	}
	return claim, nil
}

// rootEvent is called only with bounded, canonical claim bytes.
func rootEvent(claim []byte) [32]byte {
	framed := binary.BigEndian.AppendUint64([]byte("prudent-site-root-transition-event-v1\x00"), uint64(len(claim)))
	return sha256.Sum256(append(framed, claim...))
}

type SiteRootApproval struct {
	Index    uint64
	Envelope []byte
}

// SiteRootProofs carries bounded nested evidence as byte strings.
type SiteRootProofs struct {
	Successor, Predecessor []byte
	Recovery               []SiteRootApproval
}

func (p SiteRootProofs) Encode() ([]byte, error) {
	if len(p.Successor) > maxRootSuccessor || len(p.Predecessor) > maxRootApproval ||
		len(p.Recovery) == 0 || len(p.Recovery) > maxRootApprovers {
		return nil, errRootTransition
	}
	size := uint64(3)
	if p.Predecessor != nil {
		size++
	}
	wire := appendBytes(append(appendHead(nil, 5, size), 0, 1, 1), p.Successor)
	if p.Predecessor != nil {
		wire = appendBytes(append(wire, 2), p.Predecessor)
	}
	wire = appendHead(append(wire, 3), 4, uint64(len(p.Recovery)))
	for _, approval := range p.Recovery {
		if len(approval.Envelope) > maxRootApproval {
			return nil, errRootTransition
		}
		wire = appendBytes(appendHead(append(wire, 0x82), 0, approval.Index), approval.Envelope)
	}
	if _, err := DecodeSiteRootProofs(wire); err != nil {
		return nil, err
	}
	return wire, nil
}

// DecodeSiteRootProofs validates the wire shapes. Nested bytes borrow from wire.
func DecodeSiteRootProofs(wire []byte) (SiteRootProofs, error) {
	decoded, err := decodeSiteRootProofs(wire)
	return decoded.proofs, err
}

type decodedSiteRootProofs struct {
	proofs      SiteRootProofs
	successor   loggedHybrid44
	claim       SiteRootTransition
	predecessor *cose.Envelope
	approvals   []*cose.Envelope
}

func decodeSiteRootProofs(wire []byte) (decodedSiteRootProofs, error) {
	if len(wire) > maxRootTransitionBundle {
		return decodedSiteRootProofs{}, errRootTransition
	}
	r := claimReader{wire: wire}
	count := r.head(5, 4, "bundle")
	if count < 3 {
		r.fail("bundle fields")
	}
	r.exact(0, 0, "version key")
	r.exact(0, 1, "version")
	r.exact(0, 1, "successor")
	proofs := SiteRootProofs{Successor: r.byteString(maxRootSuccessor, "successor")}
	if count == 4 {
		r.exact(0, 2, "predecessor")
		proofs.Predecessor = r.byteString(maxRootApproval, "predecessor")
	}
	r.exact(0, 3, "recovery key")
	approvals := r.head(4, maxRootApprovers, "recovery")
	if approvals == 0 {
		r.fail("recovery count")
	}
	var previous uint64
	for range approvals {
		r.exact(4, 2, "recovery approval entry")
		index := r.head(0, maxRootApprovers, "approver index")
		if index <= previous {
			r.fail("approver order")
		}
		proof := r.byteString(maxRootApproval, "recovery approval")
		proofs.Recovery = append(proofs.Recovery, SiteRootApproval{index, proof})
		previous = index
	}
	if err := r.finish(); err != nil {
		return decodedSiteRootProofs{}, err
	}
	successor, err := decodeLoggedHybrid44(proofs.Successor, maxRootSuccessor)
	if err != nil {
		return decodedSiteRootProofs{}, err
	}
	claim, err := DecodeSiteRootTransition(successor.envelope.Payload)
	if err != nil {
		return decodedSiteRootProofs{}, err
	}
	if (claim.Kind == scheduledRootTransition) != (proofs.Predecessor != nil) {
		return decodedSiteRootProofs{}, errRootTransition
	}
	decoded := decodedSiteRootProofs{proofs: proofs, successor: successor, claim: claim}
	if proofs.Predecessor != nil {
		decoded.predecessor, err = decodeRootApproval(proofs.Predecessor)
		if err != nil {
			return decodedSiteRootProofs{}, err
		}
	}
	for _, proof := range proofs.Recovery {
		approval, err := decodeRootApproval(proof.Envelope)
		if err != nil {
			return decodedSiteRootProofs{}, err
		}
		decoded.approvals = append(decoded.approvals, approval)
	}
	return decoded, nil
}

func decodeRootApproval(wire []byte) (*cose.Envelope, error) {
	envelope, err := cose.Decode(wire, cose.Hybrid44, maxRootApproval)
	if err != nil {
		return nil, err
	}
	if len(envelope.Payload) != 34 || !bytes.HasPrefix(envelope.Payload, []byte{0x58, 0x20}) {
		return nil, errRootTransition
	}
	return envelope, nil
}

type SiteRootAuthority struct {
	LogOrigin                string
	Issuer                   string
	Scope, PriorEvent, LogID [32]byte
	Epoch                    uint64
	Root                     KeySet
	RecoveryKeys             []KeySet
	Threshold                int
}

type rootCheckpointReference struct {
	LogID, RootHash [32]byte
	TreeSize        uint64
}

func sharesRootSigningKey(left, right KeySet) bool {
	return left.Ed25519 == right.Ed25519 || left.MLDSA == right.MLDSA
}

func (state SiteRootAuthority) recoveryPolicyID(successor KeySet) ([32]byte, error) {
	if sharesRootSigningKey(state.Root, successor) {
		return [32]byte{}, errRootTransition
	}
	if len(state.RecoveryKeys) > maxRootApprovers {
		return [32]byte{}, errRootTransition
	}
	for _, approver := range state.RecoveryKeys {
		if sharesRootSigningKey(approver, successor) {
			return [32]byte{}, errRootTransition
		}
	}
	return state.pinnedRecoveryPolicyID()
}

func (state SiteRootAuthority) pinnedRecoveryPolicyID() ([32]byte, error) {
	count := len(state.RecoveryKeys)
	if state.Threshold <= 0 || state.Threshold > count || count > maxRootApprovers {
		return [32]byte{}, errRootTransition
	}
	input := []byte("prudent-site-root-recovery-policy-v1\x00")
	for _, value := range []int{state.Threshold, count} {
		input = append(binary.BigEndian.AppendUint64(input, 1), byte(value))
	}
	for i, approver := range state.RecoveryKeys {
		if sharesRootSigningKey(approver, state.Root) {
			return [32]byte{}, errRootTransition
		}
		for _, prior := range state.RecoveryKeys[:i] {
			if sharesRootSigningKey(approver, prior) {
				return [32]byte{}, errRootTransition
			}
		}
		input = append(binary.BigEndian.AppendUint64(input, rootKeysSize), rootKeyBytes(approver)...)
	}
	return sha256.Sum256(input), nil
}

// VerifySiteRootProofs authenticates a transition against a pinned predecessor,
// recovery policy and checkpoint. The caller owns the durable commit, clock
// floor and compare-and-swap with other transitions.
func VerifySiteRootProofs(wire []byte, state SiteRootAuthority, checkpoint transparency.TrustedCheckpoint, nowMS uint64) (SiteRootTransition, error) {
	return VerifySiteRootProofsWithReceipt(wire, state, checkpoint.Receipt(), nowMS)
}

// SiteRootReceiptReference returns the untrusted lookup key carried by a
// structurally valid bundle. Authentication still requires a trusted receipt.
func SiteRootReceiptReference(wire []byte) (transparency.CheckpointReference, error) {
	decoded, err := decodeSiteRootProofs(wire)
	if err != nil {
		return transparency.CheckpointReference{}, err
	}
	return transparency.CheckpointReference{
		TreeSize: decoded.successor.size, RootHash: decoded.successor.root,
	}, nil
}

// VerifySiteRootProofsWithReceipt accepts a receipt for either the current
// checkpoint or an ancestor authenticated against the current head.
func VerifySiteRootProofsWithReceipt(wire []byte, state SiteRootAuthority,
	receipt transparency.CheckpointReceipt, nowMS uint64) (SiteRootTransition, error) {
	decoded, err := decodeSiteRootProofs(wire)
	if err != nil {
		return SiteRootTransition{}, err
	}
	return decoded.verifyReceipt(state, receipt, nowMS)
}

func (decoded decodedSiteRootProofs) verifyReceipt(state SiteRootAuthority,
	receipt transparency.CheckpointReceipt, nowMS uint64) (SiteRootTransition, error) {
	if !receipt.ValidAt(nowMS) {
		return SiteRootTransition{}, ErrTime
	}
	floor := receipt.HeadFloor()
	if state.LogOrigin != floor.Origin {
		return SiteRootTransition{}, errRootTransition
	}
	reference := receipt.Reference()
	return decoded.verify(state, rootCheckpointReference{
		LogID: floor.LogID, RootHash: reference.RootHash, TreeSize: reference.TreeSize,
	}, nowMS)
}

func verifySiteRootProofs(wire []byte, state SiteRootAuthority, checkpoint rootCheckpointReference, nowMS uint64) (SiteRootTransition, error) {
	decoded, err := decodeSiteRootProofs(wire)
	if err != nil {
		return SiteRootTransition{}, err
	}
	return decoded.verify(state, checkpoint, nowMS)
}

func (decoded decodedSiteRootProofs) verify(state SiteRootAuthority, checkpoint rootCheckpointReference, nowMS uint64) (SiteRootTransition, error) {
	proofs, logged, claim := decoded.proofs, decoded.successor, decoded.claim
	policy, err := state.recoveryPolicyID(claim.Successor)
	if err != nil || claim.Issuer != state.Issuer || claim.Scope != state.Scope ||
		claim.PriorEpoch != state.Epoch || claim.PriorEvent != state.PriorEvent ||
		claim.PolicyID != policy || len(proofs.Recovery) < state.Threshold {
		return SiteRootTransition{}, errRootTransition
	}
	if nowMS < claim.CutoverMS || nowMS >= claim.ValidUntilMS {
		return SiteRootTransition{}, ErrTime
	}
	event := rootEvent(logged.envelope.Payload)
	if decoded.predecessor != nil {
		if err := verifyRootApproval(decoded.predecessor, event, state.Scope, "site-root-predecessor", state.Root); err != nil {
			return SiteRootTransition{}, err
		}
	}
	for i, approval := range proofs.Recovery {
		if approval.Index > uint64(len(state.RecoveryKeys)) {
			return SiteRootTransition{}, errRootTransition
		}
		keys := state.RecoveryKeys[approval.Index-1]
		if err := verifyRootApproval(decoded.approvals[i], event, state.Scope, "site-root-recovery", keys); err != nil {
			return SiteRootTransition{}, err
		}
	}
	if err := logged.envelope.Verify("site-root-successor", state.Scope[:], claim.Successor.Ed25519[:], claim.Successor.MLDSA[:]); err != nil {
		return SiteRootTransition{}, err
	}
	if logged.log != state.LogID || checkpoint.LogID != state.LogID ||
		logged.size != checkpoint.TreeSize || logged.root != checkpoint.RootHash {
		return SiteRootTransition{}, errRootTransition
	}
	context, err := cose.ExternalAAD("site-root-successor", state.Scope[:])
	if err != nil {
		return SiteRootTransition{}, err
	}
	digest, err := transparency.Digest(context, claim.Successor.Thumbprint(), state.LogID, logged.opening, logged.wire)
	if err != nil || logged.anchor.Verify(digest) != nil {
		return SiteRootTransition{}, errRootTransition
	}
	entry, err := logged.anchor.Entry(digest)
	if err != nil {
		return SiteRootTransition{}, err
	}
	root, ok := inclusionRoot(transparency.Leaf(entry), logged.index, logged.size, logged.path)
	if !ok || root != checkpoint.RootHash {
		return SiteRootTransition{}, errRootTransition
	}
	return claim, nil
}

func verifyRootApproval(envelope *cose.Envelope, event, scope [32]byte, purpose string, keys KeySet) error {
	if !bytes.Equal(envelope.Payload[2:], event[:]) {
		return errRootTransition
	}
	return envelope.Verify(purpose, scope[:], keys.Ed25519[:], keys.MLDSA[:])
}

// Paths run leaf to root and are capped by the fixed receipt decoder.
func inclusionRoot(leaf [32]byte, index, size uint64, path [][32]byte) ([32]byte, bool) {
	if index >= size {
		return [32]byte{}, false
	}
	if size == 1 {
		return leaf, len(path) == 0
	}
	if len(path) == 0 {
		return [32]byte{}, false
	}
	var left, right [32]byte
	last := len(path) - 1
	split := uint64(1) << (bits.Len64(size-1) - 1)
	var ok bool
	if index < split {
		left, ok = inclusionRoot(leaf, index, split, path[:last])
		right = path[last]
	} else {
		left = path[last]
		right, ok = inclusionRoot(leaf, index-split, size-split, path[:last])
	}
	buffer := [65]byte{1}
	copy(buffer[1:33], left[:])
	copy(buffer[33:], right[:])
	return sha256.Sum256(buffer[:]), ok
}
