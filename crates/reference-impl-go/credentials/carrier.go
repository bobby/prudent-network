package credentials

import (
	"errors"
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
)

const (
	maxCarrierBytes      = 512 * 1024
	maxCarrierCredential = 64 * 1024
	maxBootstrapCOSE     = 68 * 1024
	maxPresentationLinks = 32
	maxBootstrapLinks    = 8
	maxCarrierGroups     = 32
	maxProofHashes       = 32
)

var errCarrierBounds = errors.New("admission carrier exceeds its byte or count bound")

// Presentation carries a member and the ordered path and Group bundles
// presented by a peer. The carrier codec leaves the bundles opaque.
type Presentation struct {
	Member []byte
	Chain  [][]byte
	Groups [][]byte
}

// DecodePresentation checks the complete outer map and its resource limits.
// Returned byte strings borrow from wire. This does not authenticate a peer.
func DecodePresentation(wire []byte) (Presentation, error) {
	if len(wire) > maxCarrierBytes {
		return Presentation{}, errCarrierBounds
	}
	r := claimReader{wire: wire}
	r.versionedMap(4, "presentation")
	r.exact(0, 1, "member")
	member := r.byteString(maxCarrierCredential, "member")
	r.exact(0, 2, "chain")
	chain := r.byteStringArray(maxPresentationLinks, "chain")
	r.exact(0, 3, "groups")
	groups := r.byteStringArray(maxCarrierGroups, "groups")
	if err := r.finish(); err != nil {
		return Presentation{}, err
	}
	return Presentation{Member: member, Chain: chain, Groups: groups}, nil
}

func (p Presentation) Encode() ([]byte, error) {
	if err := checkCarrierEvidence(p.Member, p.Chain, p.Groups, maxPresentationLinks); err != nil {
		return nil, err
	}
	wire := appendBytes([]byte{0xa4, 0, 1, 1}, p.Member)
	wire = appendByteStringArray(append(wire, 2), p.Chain)
	wire = appendByteStringArray(append(wire, 3), p.Groups)
	return boundCarrier(wire)
}

func DecodeAdmissionResult(wire []byte) (bool, error) {
	if len(wire) != 5 {
		return false, ErrClaim
	}
	r := claimReader{wire: wire}
	r.versionedMap(2, "result")
	r.exact(0, 1, "accepted")
	decision := r.head(7, 21, "accepted")
	if decision != 20 && decision != 21 {
		r.fail("accepted")
	}
	if err := r.finish(); err != nil {
		return false, err
	}
	return decision == 21, nil
}

func EncodeAdmissionResult(accepted bool) []byte {
	decision := byte(0xf4)
	if accepted {
		decision = 0xf5
	}
	return []byte{0xa2, 0, 1, 1, decision}
}

// SignedBootstrap carries the signed list and signer evidence. Decoding
// validates the nested wire profiles. Callers still need to authenticate
// the signer, receipt and bootstrap signature and check network and time.
type SignedBootstrap struct {
	Envelope []byte
	Signer   []byte
	Chain    [][]byte
	Groups   [][]byte
}

// DecodeSignedBootstrap returns byte strings borrowing from wire.
func DecodeSignedBootstrap(wire []byte) (SignedBootstrap, error) {
	if len(wire) > maxCarrierBytes {
		return SignedBootstrap{}, errCarrierBounds
	}
	r := claimReader{wire: wire}
	r.exact(5, 5, "signed bootstrap")
	r.key("v")
	r.exact(0, 1, "v")
	r.key("chain")
	chain := r.byteStringArray(maxBootstrapLinks, "chain")
	r.key("envelope")
	envelope := r.byteString(maxBootstrapCOSE, "envelope")
	r.key("federation_groups")
	groups := r.byteStringArray(maxCarrierGroups, "federation_groups")
	r.key("signer_credential")
	signer := r.byteString(maxCarrierCredential, "signer_credential")
	if err := r.finish(); err != nil {
		return SignedBootstrap{}, err
	}
	bootstrap := SignedBootstrap{Envelope: envelope, Signer: signer, Chain: chain, Groups: groups}
	if err := bootstrap.checkNestedWire(); err != nil {
		return SignedBootstrap{}, err
	}
	return bootstrap, nil
}

func (b SignedBootstrap) Encode() ([]byte, error) {
	if err := checkCarrierEvidence(b.Signer, b.Chain, b.Groups, maxBootstrapLinks); err != nil {
		return nil, err
	}
	if err := b.checkNestedWire(); err != nil {
		return nil, err
	}
	wire := appendHead(appendText([]byte{0xa5}, "v"), 0, 1)
	wire = appendByteStringArray(appendText(wire, "chain"), b.Chain)
	wire = appendBytes(appendText(wire, "envelope"), b.Envelope)
	wire = appendByteStringArray(appendText(wire, "federation_groups"), b.Groups)
	wire = appendBytes(appendText(wire, "signer_credential"), b.Signer)
	return boundCarrier(wire)
}

func (b SignedBootstrap) checkNestedWire() error {
	if _, err := cose.Decode(b.Envelope, cose.Hybrid44, maxBootstrapCOSE); err != nil {
		return err
	}
	if err := checkLoggedHybrid44(b.Signer); err != nil {
		return err
	}
	for _, entries := range [][][]byte{b.Chain, b.Groups} {
		for _, entry := range entries {
			if err := checkLoggedHybrid44(entry); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkLoggedHybrid44 checks the receipt's fixed shape and index range.
// Trust in the receipt requires an authenticated checkpoint and a leaf proof.
func checkLoggedHybrid44(wire []byte) error {
	r := claimReader{wire: wire}
	r.versionedMap(4, "logged envelope")
	r.exact(0, 1, "COSE")
	envelope := r.byteString(maxCarrierCredential, "COSE")
	r.keyFixedBytes(2, 32, "opening")
	r.exact(0, 3, "receipt")

	r.versionedMap(3, "receipt")
	r.exact(0, 1, "anchor")
	r.versionedMap(3, "anchor")
	r.keyFixedBytes(1, 32, "anchor key")
	r.keyFixedBytes(2, 64, "anchor signature")

	r.exact(0, 2, "inclusion")
	r.versionedMap(5, "inclusion")
	r.keyFixedBytes(1, 32, "log ID")
	r.exact(0, 2, "log index")
	index := r.head(0, math.MaxUint64, "log index")
	r.exact(0, 3, "proof path")
	count := r.head(4, maxProofHashes, "proof path")
	for range count {
		r.exact(2, 32, "proof sibling")
		r.take(32, "proof sibling")
	}
	r.exact(0, 4, "checkpoint")
	r.versionedMap(3, "checkpoint")
	r.exact(0, 1, "tree size")
	size := r.head(0, math.MaxUint64, "tree size")
	r.keyFixedBytes(2, 32, "root hash")
	if index >= size {
		r.fail("log index outside tree")
	}
	if err := r.finish(); err != nil {
		return err
	}
	_, err := cose.Decode(envelope, cose.Hybrid44, maxCarrierCredential)
	return err
}

func (r *claimReader) versionedMap(count uint64, field string) {
	r.exact(5, count, field)
	r.exact(0, 0, "version key")
	r.exact(0, 1, "version")
}

func (r *claimReader) byteString(limit int, field string) []byte {
	n := r.head(2, uint64(limit), field)
	return r.take(int(n), field)
}

func (r *claimReader) keyFixedBytes(key uint64, size int, field string) {
	r.exact(0, key, field)
	r.exact(2, uint64(size), field)
	r.take(size, field)
}

func (r *claimReader) byteStringArray(limit int, field string) [][]byte {
	n := r.head(4, uint64(limit), field)
	entries := make([][]byte, int(n))
	for i := range entries {
		entries[i] = r.byteString(maxCarrierCredential, field)
	}
	return entries
}

func appendByteStringArray(wire []byte, entries [][]byte) []byte {
	wire = appendHead(wire, 4, uint64(len(entries)))
	for _, entry := range entries {
		wire = appendBytes(wire, entry)
	}
	return wire
}

func checkCarrierEvidence(member []byte, chain, groups [][]byte, maxLinks int) error {
	if len(member) > maxCarrierCredential || len(chain) > maxLinks || len(groups) > maxCarrierGroups {
		return errCarrierBounds
	}
	size := len(member)
	for _, entries := range [][][]byte{chain, groups} {
		for _, entry := range entries {
			if len(entry) > maxCarrierCredential {
				return errCarrierBounds
			}
			size += len(entry)
		}
	}
	if size > maxCarrierBytes {
		return errCarrierBounds
	}
	return nil
}

func boundCarrier(wire []byte) ([]byte, error) {
	if len(wire) > maxCarrierBytes {
		return nil, errCarrierBounds
	}
	return wire, nil
}
