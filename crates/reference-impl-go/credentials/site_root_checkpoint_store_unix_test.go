//go:build linux || darwin

package credentials

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bobby/prudent-network/crates/reference-impl-go/transparency"
)

func TestSiteRootProofsUseARestartedProtectedCheckpointStore(t *testing.T) {
	wire, authority, pin, floor, signed := signedRootTransitionCheckpoint(t)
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
