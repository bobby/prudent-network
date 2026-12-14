//go:build linux || darwin

package credentials

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"
	"time"

	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

const (
	offlineOfferClaimDomain = "prudent-offline-offer-claim-v1\x00"
	offlineOfferStoreMagic  = "prudent-offline-offer-redemptions-v1\x00"
	offlineOfferStoreHeader = len(offlineOfferStoreMagic) + 32
	offlineOfferRecordName  = "offline-offer-claims"
	offlineOfferLockName    = "offline-offer-claims.lock"
	maxOfflineOfferClaims   = 262_144
	maxOfflineOfferStore    = offlineOfferStoreHeader + maxOfflineOfferClaims*sha256.Size
	offlineOfferLockTimeout = 250 * time.Millisecond
)

var (
	ErrOfflineOfferReplayed    = errors.New("offline offer was already redeemed")
	ErrOfflineOfferCapacity    = errors.New("offline offer store is at capacity")
	ErrOfflineOfferUnavailable = errors.New("offline offer store is unavailable")
	ErrOfflineOfferRecovery    = errors.New("offline offer history differs from the independently retained fingerprint")
)

// OfflineOfferStore shares durable redemption decisions across workers on one
// host. It stores only claim digests and the separately provisioned store ID.
type OfflineOfferStore struct {
	file     *protectedfile.Store
	id       [32]byte
	poisoned atomic.Bool
}

// InitializeOfflineOfferStore creates a new store in a protected directory.
// An existing store is preserved.
func InitializeOfflineOfferStore(directory string, id [32]byte) error {
	file, err := openOfflineOfferFile(directory, id)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Initialize(append([]byte(offlineOfferStoreMagic), id[:]...))
}

// OpenOfflineOfferStore opens a provisioned record with the expected store ID.
func OpenOfflineOfferStore(directory string, id [32]byte) (*OfflineOfferStore, error) {
	file, err := openOfflineOfferFile(directory, id)
	if err != nil {
		return nil, err
	}
	store := &OfflineOfferStore{file: file, id: id}
	if err := file.WithLockFor(false, offlineOfferLockTimeout, func(record *protectedfile.Record) error {
		_, err := readOfflineOfferClaims(record, id)
		return err
	}); err != nil {
		file.Close()
		return nil, fmt.Errorf("%w: %w", ErrOfflineOfferUnavailable, err)
	}
	return store, nil
}

// OpenRecoveredOfflineOfferStore reopens a supervised restore while redemption
// workers are stopped. The expected fingerprint comes from outside the backup.
func OpenRecoveredOfflineOfferStore(directory string, id, expected [32]byte) (*OfflineOfferStore, error) {
	store, err := OpenOfflineOfferStore(directory, id)
	if err != nil {
		return nil, err
	}
	digest, err := store.DurableFingerprint()
	if err != nil || digest != expected {
		store.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrOfflineOfferRecovery
	}
	return store, nil
}

// DurableFingerprint covers the store ID and sorted retained claim digests.
// Quiesce workers before recording this value for a supervised backup.
func (store *OfflineOfferStore) DurableFingerprint() ([32]byte, error) {
	if store == nil || store.file == nil || store.poisoned.Load() {
		return [32]byte{}, ErrOfflineOfferUnavailable
	}
	var digest [32]byte
	err := store.file.WithLockFor(false, offlineOfferLockTimeout, func(record *protectedfile.Record) error {
		if store.poisoned.Load() {
			return ErrOfflineOfferUnavailable
		}
		state, err := readOfflineOfferClaims(record, store.id)
		if err != nil {
			return err
		}
		hash := sha256.New()
		hash.Write([]byte("prudent-offline-offer-history-v1\x00"))
		hash.Write(state[len(offlineOfferStoreMagic):])
		digest = [32]byte(hash.Sum(nil))
		return nil
	})
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: %w", ErrOfflineOfferUnavailable, err)
	}
	return digest, nil
}

func openOfflineOfferFile(directory string, id [32]byte) (*protectedfile.Store, error) {
	if id == ([32]byte{}) {
		return nil, ErrOfflineOfferUnavailable
	}
	return protectedfile.Open(directory, offlineOfferRecordName, offlineOfferLockName, maxOfflineOfferStore)
}

func (store *OfflineOfferStore) Close() error {
	return store.file.Close()
}

// Redeem authenticates the offer before committing its issuer-scoped claim.
// The returned credential must still pass the ordinary Admission verifier.
func (store *OfflineOfferStore) Redeem(wire []byte, issuer string, key [32]byte, nowMS uint64) (*OfflineOfferClaim, error) {
	claim, err := VerifyOfflineOffer(wire, issuer, key[:], nowMS)
	if err != nil {
		return nil, err
	}
	return store.redeemClaim(claim)
}

// RedeemWithTime applies the bounded outage policy. A clock failure after a
// successful commit can withhold the credential but cannot erase the claim.
func (store *OfflineOfferStore) RedeemWithTime(wire []byte, issuer string, key [32]byte,
	clock func() (roughtime.Interval, error)) (*OfflineOfferClaim, error) {
	return store.redeemWithTime(clock, func(start roughtime.Interval) (*OfflineOfferClaim, *VerifiedMembership, error) {
		claim, err := VerifyOfflineOffer(wire, issuer, key[:], start.LatestMS)
		return claim, nil, err
	})
}

// RedeemForDeploymentWithTime authenticates the delivery offer, exact device
// and logged direct membership before recording the issuer's single-use claim.
// Configure sources from independently retained status and checkpoint history.
func (store *OfflineOfferStore) RedeemForDeploymentWithTime(wire []byte, issuer string, device [32]byte,
	verifier *MembershipVerifier, sources MembershipSources,
	clock func() (roughtime.Interval, error)) (*OfflineOfferClaim, error) {
	if verifier == nil || verifier.audience == nil {
		return nil, ErrMembershipPolicy
	}
	root, ok := verifier.roots[issuer]
	if !ok {
		return nil, ErrMembershipPolicy
	}
	return store.redeemWithTime(clock, func(start roughtime.Interval) (*OfflineOfferClaim, *VerifiedMembership, error) {
		offer, err := VerifyOfflineOfferForAudience(wire, issuer, root.Ed25519[:], start.LatestMS, *verifier.audience)
		if err != nil {
			return nil, nil, err
		}
		if start.LatestMS >= offer.ExpiresAt {
			return nil, nil, ErrTime
		}
		logged, err := decodeLoggedHybrid44(offer.Credential, maxOfferCredential)
		if err != nil {
			return nil, nil, err
		}
		claim, err := DecodeMemberClaim(logged.envelope.Payload)
		if err != nil {
			return nil, nil, err
		}
		if claim.Issuer != issuer || claim.Thumbprint != device {
			return nil, nil, ErrCredentialReference
		}
		member, err := verifier.verifyPresentation(Presentation{Member: offer.Credential}, nil, sources, start.EarliestMS)
		if err != nil {
			return nil, nil, err
		}
		return offer, &member, nil
	})
}

func (store *OfflineOfferStore) redeemWithTime(clock func() (roughtime.Interval, error),
	authenticate func(roughtime.Interval) (*OfflineOfferClaim, *VerifiedMembership, error)) (*OfflineOfferClaim, error) {
	if clock == nil {
		return nil, ErrTime
	}
	start, err := clock()
	if err != nil {
		return nil, err
	}
	if start.EarliestMS > start.LatestMS {
		return nil, ErrTime
	}
	claim, member, err := authenticate(start)
	if err != nil {
		return nil, err
	}
	if start.LatestMS >= claim.ExpiresAt {
		return nil, ErrTime
	}
	previous := start
	check := func() error {
		at, err := clock()
		if err != nil {
			return err
		}
		if at.EarliestMS < previous.EarliestMS || at.LatestMS < previous.LatestMS ||
			at.EarliestMS > at.LatestMS || at.LatestMS >= claim.ExpiresAt {
			return ErrTime
		}
		previous = at
		if member != nil {
			if err := member.CheckTime(at.EarliestMS); err != nil {
				return err
			}
			return member.CheckTime(at.LatestMS)
		}
		return nil
	}
	if err := check(); err != nil {
		return nil, err
	}
	if _, err := store.redeemClaim(claim); err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	return claim, nil
}

func (store *OfflineOfferStore) redeemClaim(claim *OfflineOfferClaim) (*OfflineOfferClaim, error) {
	if store == nil || store.file == nil || store.poisoned.Load() {
		return nil, ErrOfflineOfferUnavailable
	}
	digest := offlineOfferClaimKey(claim.Issuer, claim.ID)
	err := store.file.WithLockFor(true, offlineOfferLockTimeout, func(record *protectedfile.Record) error {
		if store.poisoned.Load() {
			return ErrOfflineOfferUnavailable
		}
		state, err := readOfflineOfferClaims(record, store.id)
		if err != nil {
			return err
		}
		count := (len(state) - offlineOfferStoreHeader) / sha256.Size
		index := sort.Search(count, func(i int) bool {
			return bytes.Compare(offlineOfferClaimAt(state, i), digest[:]) >= 0
		})
		if index < count && bytes.Equal(offlineOfferClaimAt(state, index), digest[:]) {
			return ErrOfflineOfferReplayed
		}
		if count == maxOfflineOfferClaims {
			return ErrOfflineOfferCapacity
		}
		offset := offlineOfferStoreHeader + index*sha256.Size
		state = append(state, make([]byte, sha256.Size)...)
		copy(state[offset+sha256.Size:], state[offset:len(state)-sha256.Size])
		copy(state[offset:offset+sha256.Size], digest[:])
		if err := record.Write(state); err != nil {
			store.poisoned.Store(true)
			return err
		}
		return nil
	})
	if errors.Is(err, ErrOfflineOfferReplayed) || errors.Is(err, ErrOfflineOfferCapacity) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOfflineOfferUnavailable, err)
	}
	return claim, nil
}

func readOfflineOfferClaims(record *protectedfile.Record, id [32]byte) ([]byte, error) {
	wire, err := record.Read()
	if err != nil {
		return nil, err
	}
	if len(wire) < offlineOfferStoreHeader || (len(wire)-offlineOfferStoreHeader)%sha256.Size != 0 ||
		!bytes.HasPrefix(wire, []byte(offlineOfferStoreMagic)) ||
		!bytes.Equal(wire[len(offlineOfferStoreMagic):offlineOfferStoreHeader], id[:]) {
		return nil, protectedfile.ErrProtection
	}
	total := (len(wire) - offlineOfferStoreHeader) / sha256.Size
	for i := 1; i < total; i++ {
		if bytes.Compare(offlineOfferClaimAt(wire, i-1), offlineOfferClaimAt(wire, i)) >= 0 {
			return nil, protectedfile.ErrProtection
		}
	}
	return wire, nil
}

func offlineOfferClaimAt(wire []byte, index int) []byte {
	start := offlineOfferStoreHeader + index*sha256.Size
	return wire[start : start+sha256.Size]
}

func offlineOfferClaimKey(issuer string, id [16]byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(offlineOfferClaimDomain))
	hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(issuer)+len(id))))
	hash.Write([]byte(issuer))
	hash.Write(id[:])
	return [32]byte(hash.Sum(nil))
}
