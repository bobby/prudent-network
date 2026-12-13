//go:build linux || darwin

package credentials

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

func TestSiteRootProofsUseARestartedProtectedCheckpointStore(t *testing.T) {
	fixture := signedRootTransitionCheckpoint(t)
	wire, authority := fixture.bundle, fixture.authority
	pin, floor, signed := fixture.pin, fixture.floor, fixture.signed
	directory := filepath.Join(t.TempDir(), "protected")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := transparency.InitializeCheckpointStore(directory, pin, signed, floor); err != nil {
		t.Fatal(err)
	}
	store, err := transparency.OpenCheckpointStore(directory, pin, floor)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	checkpoint, err := store.Current(floor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySiteRootProofs(wire, authority, checkpoint, rootCutoverMS); err != nil {
		t.Fatalf("Site root transition failed using a restored checkpoint: %v", err)
	}
}

func TestSiteRootProofsUseRetainedReceiptAfterLogAdvances(t *testing.T) {
	f := signedRootTransitionCheckpoint(t)
	directory := filepath.Join(t.TempDir(), "protected")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := transparency.InitializeCheckpointStore(directory, f.pin, f.signed, f.floor); err != nil {
		t.Fatal(err)
	}
	store, err := transparency.OpenCheckpointStore(directory, f.pin, f.floor)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	sibling := transparency.Leaf([]byte("unrelated new log entry"))
	root := tlog.NodeHash(tlog.Hash(f.floor.RootHash), tlog.Hash(sibling))
	text := fmt.Sprintf("%s\n2\n%s\n", f.floor.Origin, base64.StdEncoding.EncodeToString(root[:]))
	signed, err := note.Sign(&note.Note{Text: text}, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	head, err := store.Advance(f.floor, signed, [][32]byte{sibling}, f.floor.ObservedAtSeconds+1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := transparency.OpenCheckpointStore(directory, f.pin, head.Floor())
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	reference, err := SiteRootReceiptReference(f.bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySiteRootProofs(f.bundle, f.authority, head, rootCutoverMS+1000); err == nil {
		t.Fatal("the old receipt unexpectedly matched the newer head")
	}
	receipt, err := restarted.Receipt(head.Floor(), reference)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySiteRootProofsWithReceipt(f.bundle, f.authority, receipt, rootCutoverMS+1000); err != nil {
		t.Fatalf("the retained lineage did not authenticate the older receipt: %v", err)
	}
}
