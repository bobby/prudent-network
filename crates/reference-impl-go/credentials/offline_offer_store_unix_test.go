//go:build linux || darwin

package credentials

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
)

var offlineOfferFixtureStoreID = [32]byte(bytes.Repeat([]byte{0xb3}, 32))

func openOfflineOfferFixture(t *testing.T, directory string) *OfflineOfferStore {
	t.Helper()
	store, err := OpenOfflineOfferStore(directory, offlineOfferFixtureStoreID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func initializeOfflineOfferFixture(t *testing.T) (string, *OfflineOfferStore) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := InitializeOfflineOfferStore(directory, offlineOfferFixtureStoreID); err != nil {
		t.Fatal(err)
	}
	return directory, openOfflineOfferFixture(t, directory)
}

func TestOfflineOfferCommitSurvivesWorkerExit(t *testing.T) {
	const workerDirectory = "PRUDENT_GO_OFFLINE_OFFER_TEST_DIRECTORY"
	wire := readCredentialFixture(t, "positive", "offline-offer-001.cbor")
	signer, _, keys := fixtureKeys(t, 0x50)
	if directory := os.Getenv(workerDirectory); directory != "" {
		store := openOfflineOfferFixture(t, directory)
		if _, err := store.Redeem(wire, tokenIssuer, keys.Ed25519, federationFixtureTime); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	directory, store := initializeOfflineOfferFixture(t)
	offer, err := VerifyOfflineOffer(wire, tokenIssuer, keys.Ed25519[:], federationFixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	_, _, wrongKey := fixtureKeys(t, 0x51)
	for _, invalid := range []struct {
		issuer string
		key    [32]byte
		now    uint64
	}{
		{"did:web:other.example", keys.Ed25519, federationFixtureTime},
		{tokenIssuer, wrongKey.Ed25519, federationFixtureTime},
		{tokenIssuer, keys.Ed25519, offer.ExpiresAt + 1},
	} {
		if claim, err := store.Redeem(wire, invalid.issuer, invalid.key, invalid.now); err == nil || claim != nil {
			t.Fatal("released an invalid offer")
		}
	}

	worker := exec.Command(os.Args[0], "-test.run", "^TestOfflineOfferCommitSurvivesWorkerExit$")
	worker.Env = append(os.Environ(), workerDirectory+"="+directory)
	if output, err := worker.CombinedOutput(); err != nil {
		t.Fatalf("offline offer worker: %v\n%s", err, output)
	}

	store = openOfflineOfferFixture(t, directory)
	if _, err := store.Redeem(wire, tokenIssuer, keys.Ed25519, federationFixtureTime); !errors.Is(err, ErrOfflineOfferReplayed) {
		t.Fatalf("persisted replay: %v", err)
	}
	state, err := os.ReadFile(filepath.Join(directory, offlineOfferRecordName))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(credentialCorpus, "offline-offer-001-claim.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != offlineOfferStoreHeader+32 || hex.EncodeToString(state[offlineOfferStoreHeader:]) != strings.TrimSpace(string(want)) {
		t.Fatal("committed digest differs from the shared Rust/Go witness")
	}

	offer.Issuer = "did:web:other.example"
	payload, err := offer.Encode()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := cose.Sign(cose.Sign1, payload, "offline-offer", nil, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherWire, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Redeem(otherWire, offer.Issuer, keys.Ed25519, federationFixtureTime); err != nil {
		t.Fatalf("another issuer's offer with the same ID: %v", err)
	}
}

func TestOfflineOfferStoreSerializesIndependentWorkers(t *testing.T) {
	directory, first := initializeOfflineOfferFixture(t)
	second := openOfflineOfferFixture(t, directory)
	wire := readCredentialFixture(t, "positive", "offline-offer-001.cbor")
	_, _, keys := fixtureKeys(t, 0x50)

	err := first.file.WithLock(true, func(_ *protectedfile.Record) error {
		_, err := second.Redeem(wire, tokenIssuer, keys.Ed25519, federationFixtureTime)
		return err
	})
	if !errors.Is(err, ErrOfflineOfferUnavailable) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("reserved writer: %v", err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	for _, store := range []*OfflineOfferStore{first, second} {
		go func() {
			<-start
			_, err := store.Redeem(wire, tokenIssuer, keys.Ed25519, federationFixtureTime)
			results <- err
		}()
	}
	close(start)
	one, two := <-results, <-results
	if one != nil {
		one, two = two, one
	}
	if one != nil {
		t.Fatalf("expected exactly one durable redemption: %v, %v", one, two)
	}
	if errors.Is(two, ErrOfflineOfferUnavailable) && errors.Is(two, os.ErrDeadlineExceeded) {
		// A contending worker may hit the bounded lock wait before the
		// winner finishes syncing. Its retry still sees the spent claim.
		_, two = second.Redeem(wire, tokenIssuer, keys.Ed25519, federationFixtureTime)
	}
	if !errors.Is(two, ErrOfflineOfferReplayed) {
		t.Fatalf("expected the spent claim to reject the losing redemption: %v", two)
	}
}

func TestOfflineOfferStoreIdentityAndCapacity(t *testing.T) {
	directory, store := initializeOfflineOfferFixture(t)
	if _, err := OpenOfflineOfferStore(t.TempDir(), offlineOfferFixtureStoreID); err == nil {
		t.Fatal("opened a missing store")
	}
	if _, err := OpenOfflineOfferStore(directory, [32]byte{1}); err == nil {
		t.Fatal("opened a store under another ID")
	}
	if err := InitializeOfflineOfferStore(directory, offlineOfferFixtureStoreID); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrote or unexpectedly failed to open an existing store: %v", err)
	}

	wire := readCredentialFixture(t, "positive", "offline-offer-001.cbor")
	_, _, keys := fixtureKeys(t, 0x50)
	offer, err := VerifyOfflineOffer(wire, tokenIssuer, keys.Ed25519[:], federationFixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	digest := offlineOfferClaimKey(offer.Issuer, offer.ID)
	err = store.file.WithLock(true, func(record *protectedfile.Record) error {
		state := make([]byte, maxOfflineOfferStore)
		copy(state, offlineOfferStoreMagic)
		copy(state[len(offlineOfferStoreMagic):], offlineOfferFixtureStoreID[:])
		for i := 0; i < maxOfflineOfferClaims-1; i++ {
			binary.BigEndian.PutUint64(offlineOfferClaimAt(state, i)[24:], uint64(i))
		}
		copy(offlineOfferClaimAt(state, maxOfflineOfferClaims-1), digest[:])
		return record.Write(state)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Redeem(wire, tokenIssuer, keys.Ed25519, federationFixtureTime); !errors.Is(err, ErrOfflineOfferReplayed) {
		t.Fatalf("existing claim at capacity: %v", err)
	}
	fresh := readCredentialFixture(t, "positive", "offline-offer-002.cbor")
	if _, err := store.Redeem(fresh, tokenIssuer, keys.Ed25519, federationFixtureTime); !errors.Is(err, ErrOfflineOfferCapacity) {
		t.Fatalf("fresh claim at capacity: %v", err)
	}
}

func TestOfflineOfferStoreRejectsMalformedRecords(t *testing.T) {
	directory, store := initializeOfflineOfferFixture(t)
	header := append([]byte(offlineOfferStoreMagic), offlineOfferFixtureStoreID[:]...)
	for _, test := range []struct {
		name string
		wire []byte
	}{
		{"truncated-digest", append(bytes.Clone(header), 1)},
		{"duplicate-digest", append(bytes.Clone(header), make([]byte, 64)...)},
		{"invalid-header", append([]byte{'X'}, header[1:]...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := store.file.WithLock(true, func(record *protectedfile.Record) error {
				return record.Write(test.wire)
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenOfflineOfferStore(directory, offlineOfferFixtureStoreID); !errors.Is(err, ErrOfflineOfferUnavailable) {
				t.Fatalf("malformed record: %v", err)
			}
		})
	}
}

var regenerateOfflineOfferRecovery = flag.Bool("regenerate-offline-offer-recovery", false, "write the common offline-offer recovery fingerprint")

func TestOfflineOfferSupervisedRecoveryCorpus(t *testing.T) {
	const now = 1_700_000_000_000
	_, _, keys := fixtureKeys(t, 0x50)
	offer := func(name string) []byte {
		return readCredentialFixture(t, "positive", "offline-offer-"+name+".cbor")
	}
	first, second, fresh := offer("001"), offer("002"), offer("003")
	readClock := func(early, late uint64) func() (roughtime.Interval, error) {
		return func() (roughtime.Interval, error) {
			return roughtime.Interval{EarliestMS: early, LatestMS: late}, nil
		}
	}
	trusted := readClock(now, now+1)
	directory, store := initializeOfflineOfferFixture(t)
	if _, err := store.RedeemWithTime(first, tokenIssuer, keys.Ed25519, trusted); err != nil {
		t.Fatal(err)
	}
	copyStore := func() string {
		t.Helper()
		target, empty := initializeOfflineOfferFixture(t)
		if err := empty.Close(); err != nil {
			t.Fatal(err)
		}
		backup, err := os.ReadFile(filepath.Join(directory, offlineOfferRecordName))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, offlineOfferRecordName), backup, 0600); err != nil {
			t.Fatal(err)
		}
		return target
	}
	older := copyStore()
	if _, err := store.RedeemWithTime(second, tokenIssuer, keys.Ed25519, trusted); err != nil {
		t.Fatal(err)
	}
	digest, err := store.DurableFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	witness := filepath.Join(credentialCorpus, "offline-offer-recovery.sha256")
	if *regenerateOfflineOfferRecovery {
		if err := os.WriteFile(witness, []byte(hex.EncodeToString(digest[:])+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(witness)
	if err != nil || hex.EncodeToString(digest[:]) != strings.TrimSpace(string(want)) {
		t.Fatalf("restored history digest = %x, want %s, read error %v", digest, want, err)
	}
	current := copyStore()
	if recovered, err := OpenRecoveredOfflineOfferStore(older, offlineOfferFixtureStoreID, digest); !errors.Is(err, ErrOfflineOfferRecovery) {
		if recovered != nil {
			recovered.Close()
		}
		t.Fatalf("older backup returned %v", err)
	}
	// Equal counts are insufficient: a different second claim has a different history.
	fork, err := OpenOfflineOfferStore(older, offlineOfferFixtureStoreID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fork.RedeemWithTime(fresh, tokenIssuer, keys.Ed25519, trusted); err != nil {
		t.Fatal(err)
	}
	fork.Close()
	if recovered, err := OpenRecoveredOfflineOfferStore(older, offlineOfferFixtureStoreID, digest); !errors.Is(err, ErrOfflineOfferRecovery) {
		if recovered != nil {
			recovered.Close()
		}
		t.Fatalf("different backup with the same claim count returned %v", err)
	}
	recovered, err := OpenRecoveredOfflineOfferStore(current, offlineOfferFixtureStoreID, digest)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	for _, spent := range [][]byte{first, second} {
		if release, err := recovered.RedeemWithTime(spent, tokenIssuer, keys.Ed25519, trusted); !errors.Is(err, ErrOfflineOfferReplayed) || release != nil {
			t.Fatalf("restored claim became redeemable: %v", err)
		}
	}
	freshClaim, err := VerifyOfflineOffer(fresh, tokenIssuer, keys.Ed25519[:], now)
	if err != nil {
		t.Fatal(err)
	}
	times := []func() (roughtime.Interval, error){nil, readClock(freshClaim.ExpiresAt-1, freshClaim.ExpiresAt)}
	for _, clock := range times {
		if release, err := recovered.RedeemWithTime(fresh, tokenIssuer, keys.Ed25519, clock); !errors.Is(err, ErrTime) || release != nil {
			t.Fatalf("uncertain time released the offer: %v", err)
		}
	}
	if current, err := recovered.DurableFingerprint(); err != nil || current != digest {
		t.Fatalf("a clock failure changed retained claims: %x, %v", current, err)
	}
	if release, err := recovered.RedeemWithTime(fresh, tokenIssuer, keys.Ed25519, trusted); err != nil || !bytes.Equal(release.Credential, freshClaim.Credential) {
		t.Fatalf("valid fresh offer after supervised restore: %v", err)
	}
	next := offer("004")
	observations := 0
	interrupted := func() (roughtime.Interval, error) {
		observations++
		if observations == 3 {
			return roughtime.Interval{}, ErrTime
		}
		return trusted()
	}
	if release, err := recovered.RedeemWithTime(next, tokenIssuer, keys.Ed25519, interrupted); !errors.Is(err, ErrTime) || release != nil {
		t.Fatalf("lost time after commit released a credential: %v", err)
	}
	if release, err := recovered.RedeemWithTime(next, tokenIssuer, keys.Ed25519, trusted); !errors.Is(err, ErrOfflineOfferReplayed) || release != nil {
		t.Fatalf("lost time after commit erased a claim: %v", err)
	}

}
