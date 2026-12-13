package credentials

import (
	"errors"
	"fmt"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

var ErrDelegationRevoked = errors.New("delegation is revoked")

// LoggedDelegation supplies one delegation, the latest status under its
// issuer, and an authenticated reference to the tree containing its receipt.
type LoggedDelegation struct {
	Wire       []byte
	Status     StatusObservation
	Checkpoint transparency.CheckpointReceipt
}

// VerifiedDelegation describes the chain's anchor-to-subject Site path and
// the tail's authority. Multi-hop admission also requires authenticated
// Group authorization for this complete path. Individual members must
// separately authenticate against the tail and its capability ceiling.
type VerifiedDelegation struct {
	Sites        []string
	TailKeys     KeySet
	Capabilities []string
}

// VerifyLoggedDelegation authenticates all links against the configured Site
// root and log. The caller supplies current observations from retained
// history and checks the resulting authority at the same decision time.
func VerifyLoggedDelegation(chain []LoggedDelegation, anchor string, anchorKeys KeySet, logID [32]byte,
	nowMS uint64) (VerifiedDelegation, error) {
	if len(chain) == 0 || len(chain) > maxPresentationLinks {
		return VerifiedDelegation{}, errCarrierBounds
	}
	references := make([]transparency.CheckpointReference, len(chain))
	for hop, link := range chain {
		if !link.Checkpoint.ValidAt(nowMS) || link.Checkpoint.HeadFloor().LogID != logID {
			return VerifiedDelegation{}, fmt.Errorf("delegation hop %d: %w", hop, ErrLoggedReceipt)
		}
		references[hop] = link.Checkpoint.Reference()
	}
	return verifyDelegationLinks(chain, references, anchor, anchorKeys, logID, nowMS)
}

func verifyDelegationLinks(chain []LoggedDelegation, references []transparency.CheckpointReference,
	anchor string, anchorKeys KeySet, logID [32]byte, nowMS uint64) (VerifiedDelegation, error) {
	sites := make([]string, 1, len(chain)+1)
	sites[0] = anchor
	issuer, keys := anchor, anchorKeys
	var scopes []string
	for hop, link := range chain {
		claim, err := verifyDelegationLink(link, references[hop], issuer, keys, logID, nowMS)
		if err != nil {
			return VerifiedDelegation{}, fmt.Errorf("delegation hop %d: %w", hop, err)
		}
		if hop > 0 {
			if err := claim.CheckScopeCeiling(scopes); err != nil {
				return VerifiedDelegation{}, fmt.Errorf("delegation hop %d: %w", hop, err)
			}
		}
		issuer, keys = claim.Subject, claim.SubjectKeys
		scopes = claim.Capabilities
		sites = append(sites, issuer)
	}
	return VerifiedDelegation{Sites: sites, TailKeys: keys, Capabilities: scopes}, nil
}

func verifyDelegationLink(link LoggedDelegation, reference transparency.CheckpointReference,
	issuer string, keys KeySet, logID [32]byte, nowMS uint64) (*XSiteClaim, error) {
	logged, err := decodeLoggedHybrid44(link.Wire, maxCarrierCredential)
	if err != nil {
		return nil, err
	}
	claim, err := verifyXSiteEnvelope(logged.envelope, issuer, keys.Ed25519[:], keys.MLDSA[:], nowMS)
	if err != nil {
		return nil, err
	}
	revoked, err := link.Status.revokedWithKey(issuer, claim.Status, keys.Ed25519, nowMS)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, ErrDelegationRevoked
	}
	if err := logged.verifyReceipt("x-site-trust", nil, keys, logID, reference); err != nil {
		return nil, err
	}
	return claim, nil
}
