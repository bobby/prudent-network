//go:build linux || darwin

package credentials

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

func readStatusFixture(t *testing.T, dir, name string) []byte {
	t.Helper()
	wire, err := os.ReadFile(filepath.Join("../../../spec/vectors", dir, name+".cbor"))
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

var regenerateStatusHistorySnapshot = flag.Bool(
	"regenerate-status-history-snapshot", false, "write the canonical status history recovery snapshot",
)

func TestStatusHistoryRustRecords(t *testing.T) {
	const dir = "status-history"
	_, _, keys := fixtureKeys(t, 0x50)
	issuer := "did:web:site-a.example"
	ref := StatusReference{URL: "https://site-a.example/opaque-status", Bucket: 7}
	meta := statusHistoryMetadata{id: repeatedBytes32(0xc2), timeFloor: 1_700_000_000_000, count: 1, inflated: 1}
	envelope := readStatusFixture(t, "status-list", "positive/bucket-valid")
	identity := readStatusFixture(t, dir, "positive/identity")
	metadata := readStatusFixture(t, dir, "positive/metadata")
	record := readStatusFixture(t, dir, "positive/observation")
	if !bytes.Equal(statusHistoryIdentity(issuer, ref), identity) ||
		!bytes.Equal(meta.encode(), metadata) ||
		!bytes.Equal(encodeStatusHistoryRecord(keys.Ed25519, meta.timeFloor, envelope), record) {
		t.Fatal("Go local records differ from Rust's exported production records")
	}
	if got, err := decodeStatusHistoryMetadata(metadata); err != nil || got != meta {
		t.Fatalf("metadata = %+v, %v", got, err)
	}
	if got, gotRef, err := decodeStatusHistoryIdentity(identity); err != nil || got != issuer || gotRef != ref {
		t.Fatalf("identity = %q, %+v, %v", got, gotRef, err)
	}
	if got, err := decodeStatusHistoryRecord(record); err != nil || got.key != keys.Ed25519 ||
		got.observedAt != meta.timeFloor || !bytes.Equal(got.envelope, envelope) {
		t.Fatalf("observation = %v", err)
	}
	snapshot := statusHistorySnapshot{meta: meta, rows: []statusHistoryRow{{identity, record}}}
	wire, err := snapshot.encode()
	if err != nil {
		t.Fatal(err)
	}
	if *regenerateStatusHistorySnapshot {
		path := filepath.Join("../../../spec/vectors", dir, "positive/snapshot.cbor")
		if err := os.WriteFile(path, wire, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(wire, readStatusFixture(t, dir, "positive/snapshot")) {
		t.Fatal("status history snapshot differs from the locked recovery witness")
	}
	for _, name := range []string{"count-width", "id-length", "unknown", "version"} {
		if _, err := decodeStatusHistoryMetadata(readStatusFixture(t, dir, "negative/metadata-"+name)); err == nil {
			t.Fatal("accepted invalid metadata", name)
		}
	}
	if _, _, err := decodeStatusHistoryIdentity(readStatusFixture(t, dir, "negative/identity-bucket-width")); err == nil {
		t.Fatal("accepted oversized bucket ID")
	}
	if _, err := decodeStatusHistoryRecord(readStatusFixture(t, dir, "negative/observation-root-length")); err == nil {
		t.Fatal("accepted truncated observation key")
	}
}

func TestStatusHistoryRetainsRevocationAfterRestart(t *testing.T) {
	const issued = 1_700_000_000_000
	const issuer = "did:web:site-a.example"
	ref := StatusReference{URL: "https://site-a.example/opaque-status", Bucket: 7}
	otherRef := ref
	otherRef.Index = 1
	_, _, keys := fixtureKeys(t, 0x50)
	pins := map[string][32]byte{issuer: keys.Ed25519}
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	genesis, err := InitializeStatusHistory(dir, repeatedBytes32(0xc2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InitializeStatusHistory(dir, genesis.StoreID); !errors.Is(err, os.ErrExist) {
		t.Fatalf("reinitialization: %v", err)
	}
	history, err := OpenStatusHistory(dir, pins, genesis)
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()
	if _, err := history.RetainedCeiling(genesis, issuer, ref, issued); !errors.Is(err, ErrStatusHistoryMissing) {
		t.Fatalf("missing observation: %v", err)
	}
	// Independently opened writers both begin with the same trusted floor.
	other, err := OpenStatusHistory(dir, pins, genesis)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	clear := readStatusFixture(t, "status-list", "positive/bucket-valid")
	type result struct {
		floor StatusHistoryFloor
		err   error
	}
	results := make(chan result, 2)
	var workers sync.WaitGroup
	for _, store := range []*StatusHistory{history, other} {
		workers.Go(func() {
			floor, err := store.Observe(genesis, clear, issuer, ref, issued)
			results <- result{floor, err}
		})
	}
	workers.Wait()
	a, b := <-results, <-results
	if errors.Is(a.err, ErrStatusHistoryContinuity) {
		a, b = b, a
	}
	if a.err != nil || !errors.Is(b.err, ErrStatusHistoryContinuity) {
		t.Fatalf("concurrent observations: %v, %v", a.err, b.err)
	}
	revocation := readStatusFixture(t, "status-list", "positive/bucket-revoked")
	revoked, err := history.Observe(a.floor, revocation, issuer, ref, issued+100)
	if err != nil || revoked.TimeFloorMS != issued+100 {
		t.Fatalf("committed revocation: %v", err)
	}
	if err := history.Close(); err != nil {
		t.Fatal(err)
	}
	if opened, err := OpenStatusHistory(dir, pins, a.floor); !errors.Is(err, ErrStatusHistoryContinuity) {
		if opened != nil {
			opened.Close()
		}
		t.Fatalf("opened with stale floor: %v", err)
	}
	if opened, err := OpenStatusHistory(dir, nil, revoked); !errors.Is(err, ErrStatusHistory) {
		if opened != nil {
			opened.Close()
		}
		t.Fatalf("opened without configured key: %v", err)
	}
	reopened, err := OpenStatusHistory(dir, pins, revoked)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.RetainedCeiling(revoked, issuer, otherRef, issued+99); !errors.Is(err, ErrStatusRollback) {
		t.Fatalf("retained clock rollback: %v", err)
	}
	expiry := uint64(issued + maxStatusValidityMS)
	if _, err := reopened.RetainedCeiling(revoked, issuer, ref, expiry); !errors.Is(err, ErrStatusKnownRevoked) {
		t.Fatalf("expired publication forgot its revocation: %v", err)
	}
	if ceiling, err := reopened.RetainedCeiling(revoked, issuer, otherRef, expiry+1); err != nil || ceiling != expiry {
		t.Fatalf("clear bit extended original ceiling: %d, %v", ceiling, err)
	}
	cleared := readStatusFixture(t, "status-list", "negative/bucket-cleared-revocation")
	if _, err := reopened.Observe(revoked, cleared, issuer, ref, issued+100); !errors.Is(err, ErrStatusRollback) {
		t.Fatalf("higher generation cleared the retained revocation: %v", err)
	}
	path := filepath.Join(dir, statusHistoryFile)
	wire, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wire[len(wire)-1] ^= 1
	if err := os.WriteFile(path, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.RetainedCeiling(revoked, issuer, ref, expiry); !errors.Is(err, ErrStatusHistoryContinuity) {
		t.Fatalf("read tampered history: %v", err)
	}
}

func TestEnrollmentDurableStatusDeniesRevocationAndRestoredHistory(t *testing.T) {
	f := enrollmentFixtureFor(t, 2)
	dir := filepath.Join(t.TempDir(), "issuer status")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	floor, err := InitializeStatusHistory(dir, repeatedBytes32(0x46))
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string][32]byte{enrollmentSite: [32]byte(f.material.Ed25519.Public().(ed25519.PublicKey))}
	history, err := OpenStatusHistory(dir, pins, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer history.Close()
	ref := f.approval.Status
	advance := func(generation uint64, bits byte) {
		t.Helper()
		wire := signedEnrollmentStatus(t, f.material.Ed25519, enrollmentSite, ref, generation, enrollmentNow+1000, bits, false)
		next, err := history.Observe(floor, wire, enrollmentSite, ref, f.clock.Load())
		if err != nil {
			t.Fatal(err)
		}
		floor = next
	}
	advance(1, 0)
	path := filepath.Join(dir, statusHistoryFile)
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	*f.status = func(issuer string, ref StatusReference, now uint64) (StatusObservation, error) {
		return history.CurrentObservation(floor, issuer, ref, now)
	}
	token := f.exchange(t, f.offer(t, 0x42, nil), nil)
	proof := f.proof(t, token.Nonce)
	*f.log = func([32]byte, [64]byte, transparency.Anchor, uint64) (EnrollmentInclusion, error) {
		t.Fatal("an unauthorized credential reached the log")
		return EnrollmentInclusion{}, nil
	}
	advance(2, 0x04)
	if wire, err := f.issuer.Redeem(token.AccessToken, proof, f.material); wire != nil || !errors.Is(err, ErrEnrollmentRevoked) {
		t.Fatalf("issued against a revoked bit: %v", err)
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if wire, err := f.issuer.Redeem(token.AccessToken, proof, f.material); wire != nil ||
		!errors.Is(err, ErrEnrollmentStatus) || !errors.Is(err, ErrStatusHistoryContinuity) {
		t.Fatalf("issued from before the retained history floor: %v", err)
	}
}

func TestEnrollmentIntervalRejectsStatusWithoutChangingDurableHistory(t *testing.T) {
	f := enrollmentFixtureFor(t, 2)
	dir := filepath.Join(t.TempDir(), "issuer status")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	floor, err := InitializeStatusHistory(dir, repeatedBytes32(0x46))
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string][32]byte{enrollmentSite: [32]byte(f.material.Ed25519.Public().(ed25519.PublicKey))}
	history, err := OpenStatusHistory(dir, pins, floor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if history != nil {
			history.Close()
		}
	})
	ref := f.approval.Status
	original := signedEnrollmentStatus(t, f.material.Ed25519, enrollmentSite, ref, 1, enrollmentNow+5_000, 0, false)
	floor, err = history.Observe(floor, original, enrollmentSite, ref, enrollmentNow)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, statusHistoryFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	now := roughtime.Interval{EarliestMS: enrollmentNow + 100, LatestMS: enrollmentNow + 1_000}
	candidate := signedEnrollmentStatus(t, f.material.Ed25519, enrollmentSite, ref, 2, now.LatestMS, 0, false)
	issuer, err := NewEnrollmentIssuerWithInterval(f.issuer.authority, f.issuer.keys, f.issuer.logID, f.issuer.capacity,
		func() (roughtime.Interval, error) { return now, nil },
		func(site string, ref StatusReference, observed roughtime.Interval) (StatusObservation, error) {
			next, err := history.ObserveAtInterval(floor, candidate, site, ref, observed)
			if err != nil {
				return StatusObservation{}, err
			}
			floor = next
			return history.CurrentObservationAtInterval(floor, site, ref, observed)
		}, singleEnrollmentLeaf)
	if err != nil {
		t.Fatal(err)
	}
	code := repeatedBytes32(0x42)
	if offer, err := issuer.Offer(code, f.approval, nil); offer != "" || !errors.Is(err, ErrEnrollmentStatus) || !errors.Is(err, ErrTime) {
		t.Fatalf("status expiring at the upper bound should reject the offer: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejected status update changed retained history")
	}

	if err := history.Close(); err != nil {
		t.Fatal(err)
	}
	history, err = OpenStatusHistory(dir, pins, floor)
	if err != nil {
		t.Fatal(err)
	}
	if observation, err := history.CurrentObservationAtInterval(floor, enrollmentSite, ref, now); err != nil ||
		observation.claim.Generation != 1 || observation.claim.ValidUntilMS != enrollmentNow+5_000 {
		t.Fatalf("reopened history did not preserve the original authority: %v", err)
	}

	candidate = signedEnrollmentStatus(t, f.material.Ed25519, enrollmentSite, ref, 2, enrollmentNow+2_000, 0, false)
	if offer, err := issuer.Offer(code, f.approval, nil); offer == "" || err != nil {
		t.Fatalf("fresh generation did not allow retry of the original offer: %v", err)
	}
}
