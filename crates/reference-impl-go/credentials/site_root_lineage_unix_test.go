//go:build linux || darwin

package credentials

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/roughtime"
	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func commitTime(now uint64) func() (uint64, error) {
	return func() (uint64, error) { return now, nil }
}

func openRootCommitFixture(t *testing.T) (rootCheckpointFixture, string, *transparency.CheckpointStore, *SiteRootLineage, SiteRootLineageFloor) {
	t.Helper()
	f := signedRootTransitionCheckpoint(t)
	dir := filepath.Join(t.TempDir(), "protected")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := transparency.InitializeCheckpointStore(dir, f.pin, f.signed, f.floor); err != nil {
		t.Fatal(err)
	}
	store, err := transparency.OpenCheckpointStore(dir, f.pin, f.floor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	floor, err := InitializeSiteRootLineage(dir, f.authority)
	if err != nil {
		t.Fatal(err)
	}
	lineage, err := OpenSiteRootLineage(dir, f.authority, floor)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lineage.Close() })
	return f, dir, store, lineage, floor
}

func TestSiteRootLineageCommitsAndReopens(t *testing.T) {
	f, dir, checkpoints, lineage, genesis := openRootCommitFixture(t)
	if _, err := InitializeSiteRootLineage(dir, f.authority); !errors.Is(err, os.ErrExist) {
		t.Fatalf("lineage reprovisioning: %v", err)
	}
	bounds := func(earliest, latest uint64) func() (roughtime.Interval, error) {
		return func() (roughtime.Interval, error) {
			return roughtime.Interval{EarliestMS: earliest, LatestMS: latest}, nil
		}
	}
	for _, sample := range []struct{ earliest, latest uint64 }{
		{rootCutoverMS - 1, rootCutoverMS + 1},
		{rootCutoverMS + 89_999, rootCutoverMS + 90_000},
	} {
		if _, _, err := lineage.VerifyAndCommitWithTime(genesis, f.bundle, checkpoints, f.floor, bounds(sample.earliest, sample.latest)); !errors.Is(err, ErrTime) {
			t.Fatalf("transition straddling a time boundary: %v", err)
		}
	}
	// The claim expires between the two trusted clock samples.
	times := []roughtime.Interval{
		{EarliestMS: rootCutoverMS, LatestMS: rootCutoverMS + 1},
		{EarliestMS: rootCutoverMS + 89_999, LatestMS: rootCutoverMS + 90_000},
	}
	clock := func() (roughtime.Interval, error) {
		now := times[0]
		times = times[1:]
		return now, nil
	}
	if _, _, err := lineage.VerifyAndCommitWithTime(genesis, f.bundle, checkpoints, f.floor, clock); !errors.Is(err, ErrTime) {
		t.Fatalf("expired transition: %v", err)
	}
	now := uint64(rootCutoverMS + 2000)
	outcome, head, err := lineage.VerifyAndCommitWithTime(genesis, f.bundle, checkpoints, f.floor, bounds(now, now+20))
	if err != nil || outcome != SiteRootAccepted || head.Epoch != genesis.Epoch+1 || head.TimeFloorMS != now {
		t.Fatalf("commit result = %v, %+v, %v", outcome, head, err)
	}
	if err := lineage.Close(); err != nil {
		t.Fatal(err)
	}
	if stale, err := OpenSiteRootLineage(dir, f.authority, genesis); !errors.Is(err, ErrSiteRootContinuity) {
		if stale != nil {
			stale.Close()
		}
		t.Fatalf("old floor opened successor: %v", err)
	}
	restarted, err := OpenSiteRootLineage(dir, f.authority, head)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	decoded, err := decodeSiteRootProofs(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	active, err := restarted.ActiveAuthority(head)
	if err != nil || active.Root != decoded.claim.Successor || active.PriorEvent != head.EventID {
		t.Fatalf("successor unavailable after restart: %v", err)
	}
	active.RecoveryKeys[0] = KeySet{}
	if _, _, err := restarted.VerifyAndCommit(head, f.bundle, checkpoints, f.floor, commitTime(now-1)); !errors.Is(err, ErrTime) {
		t.Fatalf("rollback replay: %v", err)
	}
	outcome, replay, err := restarted.VerifyAndCommit(head, f.bundle, checkpoints, f.floor, commitTime(now+1))
	if err != nil || outcome != SiteRootAlreadyAccepted || replay != head {
		t.Fatalf("replay result = %v, %+v, %v", outcome, replay, err)
	}
	path := filepath.Join(dir, siteRootLineageFile)
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the file parseable while changing its committed clock floor.
	disk[lineageQuarantineOffset-1] ^= 1
	if err := os.WriteFile(path, disk, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.ActiveAuthority(head); !errors.Is(err, ErrSiteRootContinuity) {
		t.Fatalf("changed clock floor: %v", err)
	}
}

func TestSiteRootLineageConcurrentCommitQuarantinesAuthenticatedConflict(t *testing.T) {
	f, dir, checkpoints, first, genesis := openRootCommitFixture(t)
	competing, _, leaf := produceRootTransition(t, scheduledRootTransition, f.floor.LogID)
	root := tlog.NodeHash(tlog.Hash(f.floor.RootHash), tlog.Hash(leaf.RootHash))
	decoded, err := decodeLoggedHybrid44(competing.Successor, maxRootSuccessor)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the size-one inclusion reference with a verified right-leaf path.
	receipt := appendBytes([]byte{0xa4, 0, 1, 1}, decoded.wire)
	receipt = appendBytes(append(receipt, 2), decoded.opening[:])
	receipt = appendBytes(append(receipt, 3, 0xa3, 0, 1, 1, 0xa3, 0, 1, 1), decoded.anchor.Public[:])
	receipt = appendBytes(append(receipt, 2), decoded.anchor.Signature[:])
	receipt = appendBytes(append(receipt, 2, 0xa5, 0, 1, 1), decoded.log[:])
	receipt = append(receipt, 2, 1, 3, 0x81)
	receipt = appendBytes(receipt, f.floor.RootHash[:])
	receipt = appendBytes(append(receipt, 4, 0xa3, 0, 1, 1, 2, 2), root[:])
	competing.Successor = receipt
	conflict, err := competing.Encode()
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("%s\n2\n%s\n", f.floor.Origin, base64.StdEncoding.EncodeToString(root[:]))
	signed, err := note.Sign(&note.Note{Text: text}, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := checkpoints.Advance(f.floor, signed, [][32]byte{leaf.RootHash}, f.floor.ObservedAtSeconds+1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := OpenSiteRootLineage(dir, f.authority, genesis)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	now := commitTime(rootCutoverMS + 1000)
	type result struct {
		outcome SiteRootCommitOutcome
		floor   SiteRootLineageFloor
		err     error
	}
	results := make(chan result, 2)
	var workers sync.WaitGroup
	for _, store := range []*SiteRootLineage{first, second} {
		workers.Go(func() {
			outcome, floor, err := store.VerifyAndCommit(genesis, f.bundle, checkpoints, checkpoint.Floor(), now)
			results <- result{outcome, floor, err}
		})
	}
	workers.Wait()
	a, b := <-results, <-results
	if errors.Is(a.err, ErrSiteRootContinuity) {
		a, b = b, a
	}
	if a.err != nil || a.outcome != SiteRootAccepted || !errors.Is(b.err, ErrSiteRootContinuity) {
		t.Fatalf("commit race = %+v, %+v", a, b)
	}
	bad := slices.Clone(conflict)
	bad[len(bad)-1] ^= 1
	if _, _, err := second.VerifyAndCommit(a.floor, bad, checkpoints, checkpoint.Floor(), now); err == nil {
		t.Fatal("an invalid competing approval changed the lineage")
	}
	if _, err := second.ActiveAuthority(a.floor); err != nil {
		t.Fatalf("invalid competing approval disturbed the accepted authority: %v", err)
	}
	outcome, quarantined, err := second.VerifyAndCommit(a.floor, conflict, checkpoints, checkpoint.Floor(), now)
	if err != nil || outcome != SiteRootConflictQuarantined || !quarantined.Quarantined ||
		quarantined.EventID != a.floor.EventID || quarantined.ConflictingEvent != rootEvent(decoded.envelope.Payload) {
		t.Fatalf("competing successor = %v, %+v, %v", outcome, quarantined, err)
	}
	reopened, err := OpenSiteRootLineage(dir, f.authority, quarantined)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.ActiveAuthority(a.floor); !errors.Is(err, ErrSiteRootContinuity) {
		t.Fatalf("pre-quarantine floor matched quarantined state: %v", err)
	}
	if _, err := reopened.ActiveAuthority(quarantined); !errors.Is(err, ErrSiteRootQuarantined) {
		t.Fatalf("quarantined lineage activated a root: %v", err)
	}
}
