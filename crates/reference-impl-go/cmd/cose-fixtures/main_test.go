package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestReciprocalFixturesRegenerateExactly(t *testing.T) {
	dir := t.TempDir()
	if err := run(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 7 {
		t.Fatalf("fixture count %d", len(entries))
	}
	for _, entry := range entries {
		generated, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		locked, err := os.ReadFile(filepath.Join("../../../../spec/vectors/cose/interop", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(generated, locked) {
			t.Errorf("fixture drift: %s", entry.Name())
		}
	}
}
