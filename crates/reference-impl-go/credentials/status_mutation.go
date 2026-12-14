package credentials

import (
	"math"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

const (
	statusMutationPurpose        = "status-mutation"
	maxStatusMutationAgeMS       = 86_400_000
	maxStatusMutationPayload     = 1024
	maxLoggedStatusMutationBytes = 4096
)

// StatusMutationClaim is a single status-feed event. Sequence and bucket
// applicability are stateful checks for the consumer of the verified event.
type StatusMutationClaim struct {
	Sequence, TimestampMS uint64
	Bucket, Index         uint32
	Revoked               bool
}

// Encode produces the deterministic mutation payload, before envelope signing.
func (c StatusMutationClaim) Encode() []byte {
	wire := appendHead(nil, 5, 6)
	wire = appendHead(appendText(wire, "v"), 0, 1)
	wire = appendHead(appendText(wire, "seq"), 0, c.Sequence)
	wire = appendHead(appendText(wire, "index"), 0, uint64(c.Index))
	wire = appendHead(appendText(wire, "bucket"), 0, uint64(c.Bucket))
	wire = appendText(wire, "new_value")
	if c.Revoked {
		wire = append(wire, 0xf5)
	} else {
		wire = append(wire, 0xf4)
	}
	return appendHead(appendText(wire, "timestamp"), 0, c.TimestampMS)
}

func decodeStatusMutation(wire []byte) (StatusMutationClaim, error) {
	if len(wire) > maxStatusMutationPayload {
		return StatusMutationClaim{}, ErrClaim
	}
	r := claimReader{wire: wire}
	r.exact(5, 6, "status mutation")
	r.key("v")
	r.exact(0, 1, "version")
	r.key("seq")
	var c StatusMutationClaim
	c.Sequence = r.head(0, math.MaxUint64, "sequence")
	r.key("index")
	c.Index = uint32(r.head(0, math.MaxUint32, "index"))
	r.key("bucket")
	c.Bucket = uint32(r.head(0, math.MaxUint32, "bucket"))
	r.key("new_value")
	switch r.head(7, 21, "new value") {
	case 20:
	case 21:
		c.Revoked = true
	default:
		r.fail("new value")
	}
	r.key("timestamp")
	c.TimestampMS = r.head(0, math.MaxUint64, "timestamp")
	if err := r.finish(); err != nil {
		return StatusMutationClaim{}, err
	}
	return c, nil
}

// VerifyLoggedStatusMutation checks the exact pinned Site, signature and
// authenticated checkpoint receipt. The result still requires the consumer's
// sequence, gap and bucket policy before application.
func VerifyLoggedStatusMutation(wire []byte, issuer string, catalogue StatusCatalogueID, keys KeySet, log CredentialLogPin,
	receipt transparency.CheckpointReceipt, nowMS uint64) (StatusMutationClaim, error) {
	binding, err := catalogue.bind(issuer)
	if err != nil {
		return StatusMutationClaim{}, err
	}
	logged, err := decodeLoggedEnvelope(wire, cose.Sign1, maxLoggedStatusMutationBytes)
	if err != nil {
		return StatusMutationClaim{}, err
	}
	c, err := decodeStatusMutation(logged.envelope.Payload)
	if err != nil {
		return StatusMutationClaim{}, err
	}
	if !c.Revoked {
		return StatusMutationClaim{}, ErrClaim
	}
	if c.TimestampMS > nowMS || nowMS-c.TimestampMS > maxStatusMutationAgeMS {
		return StatusMutationClaim{}, ErrTime
	}
	if err := logged.envelope.Verify(statusMutationPurpose, binding[:], keys.Ed25519[:], nil); err != nil {
		return StatusMutationClaim{}, err
	}
	if err := logged.verifyReceipt(statusMutationPurpose, binding[:], keys, log, receipt, nowMS); err != nil {
		return StatusMutationClaim{}, err
	}
	return c, nil
}
