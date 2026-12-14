//go:build linux || darwin

package credentials

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/cose"
	"github.com/bobby/prudent-network/crates/reference-impl-go/internal/protectedfile"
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
	if one != nil || !errors.Is(two, ErrOfflineOfferReplayed) {
		t.Fatalf("expected one durable redemption and one replay: %v, %v", one, two)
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
