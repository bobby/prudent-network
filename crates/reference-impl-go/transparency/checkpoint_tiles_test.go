package transparency

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

const fixtureTilePrefix = "/private/log"
const oldTileCheckpointSize = 263
const newTileCheckpointSize = 777

// Build the fixture using the Go log oracle. Its tile paths include the
// configured height, which the fixed-height C2SP protocol omits.
func tileFixture(t *testing.T) ([32]byte, [32]byte, map[string][]byte) {
	t.Helper()
	var stored []tlog.Hash
	reader := tlog.HashReaderFunc(func(indices []int64) ([]tlog.Hash, error) {
		out := make([]tlog.Hash, 0, len(indices))
		for _, index := range indices {
			out = append(out, stored[index])
		}
		return out, nil
	})
	const available = 1024
	for i := range available {
		hashes, err := tlog.StoredHashes(int64(i), []byte{byte(i / 256), byte(i)}, reader)
		if err != nil {
			t.Fatal(err)
		}
		stored = append(stored, hashes...)
	}
	oldRoot, err := tlog.TreeHash(oldTileCheckpointSize, reader)
	if err != nil {
		t.Fatal(err)
	}
	nextRoot, err := tlog.TreeHash(newTileCheckpointSize, reader)
	if err != nil {
		t.Fatal(err)
	}
	tiles := make(map[string][]byte)
	for _, size := range []int64{newTileCheckpointSize, available} {
		for level, levelWidth := 0, size; levelWidth > 0; level, levelWidth = level+1, levelWidth/256 {
			count := levelWidth
			for index := int64(0); count > 0; index++ {
				width := min(count, 256)
				tile := tlog.Tile{H: 8, L: level, N: index, W: int(width)}
				data, err := tlog.ReadTileData(tile, reader)
				if err != nil {
					t.Fatal(err)
				}
				path := fixtureTilePrefix + "/tile/" + strings.TrimPrefix(tile.Path(), "tile/8/")
				tiles[path] = data
				count -= width
			}
		}
	}
	return [32]byte(oldRoot), [32]byte(nextRoot), tiles
}

func TestCheckpointTileRefreshThroughPinnedHTTPS(t *testing.T) {
	const origin = "community.example/log"
	const observed = 2000
	signer, key := checkpointSigner(t, "community.example/log-key")
	pin, err := NewCheckpointPin(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot, nextRoot, tiles := tileFixture(t)
	oldNote := signedCheckpoint(t, signer, origin, oldTileCheckpointSize, oldRoot)
	latest := signedCheckpoint(t, signer, origin, newTileCheckpointSize, nextRoot)
	floor := CheckpointFloor{origin, pin.LogID(), oldRoot, oldTileCheckpointSize, observed}
	previous, err := pin.Restore(oldNote, floor)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		logNote     []byte
		mode        string
		advance     bool
		expectTiles bool
	}{
		{"advances", latest, "", true, true},
		{"partial-fallback", latest, "missing-leaf-partial", true, true},
		{"unchanged", oldNote, "", false, false},
		{"tampered-tile", latest, "corrupt", false, true},
		{"oversized-tile", latest, "oversized", false, true},
		{"short-tile", latest, "short", false, true},
		{"unexpected-partial-failure", latest, "unavailable-partial", false, true},
		{"clock-regression", latest, "clock-regression", false, true},
		{"malformed-note", []byte("unsigned checkpoint"), "", false, false},
		{"same-size-fork", signedCheckpoint(t, signer, origin, oldTileCheckpointSize, nextRoot), "", false, false},
		{"signed-rollback", signedCheckpoint(t, signer, origin, oldTileCheckpointSize-1, oldRoot), "", false, false},
		{"redirect-rejected", latest, "redirect", false, false},
		{"oversized-note", bytes.Repeat([]byte{'x'}, maxCheckpointBytes+1), "", false, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var mu sync.Mutex
			requested := make(map[string]bool)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requested[r.URL.Path] = true
				mu.Unlock()
				if r.URL.Path == fixtureTilePrefix+"/checkpoint" {
					if test.mode == "redirect" {
						http.Redirect(w, r, "/unexpected-redirect", http.StatusFound)
						return
					}
					_, _ = w.Write(test.logNote)
					return
				}
				data, exists := tiles[r.URL.Path]
				if !exists {
					http.NotFound(w, r)
					return
				}
				if test.mode == "missing-leaf-partial" &&
					strings.HasPrefix(r.URL.Path, fixtureTilePrefix+"/tile/0/") &&
					strings.Contains(r.URL.Path, ".p/") {
					http.NotFound(w, r)
					return
				}
				if test.mode == "unavailable-partial" && strings.Contains(r.URL.Path, ".p/") {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
				switch test.mode {
				case "corrupt":
					data = bytes.Clone(data)
					for i := range data {
						data[i] ^= 1
					}
				case "oversized":
					data = append(bytes.Clone(data), 0)
				case "short":
					data = data[:len(data)-1]
				}
				_, _ = w.Write(data)
			}))
			defer server.Close()

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			source, err := NewCheckpointTileSource(server.URL+fixtureTilePrefix, pin, roots)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			refreshed, err := source.Refresh(context.Background(), previous, func() (uint64, error) {
				calls++
				if calls == 2 && test.mode == "clock-regression" {
					return observed, nil
				}
				return observed + uint64(calls), nil
			})
			mu.Lock()
			defer mu.Unlock()
			if requested["/unexpected-redirect"] {
				t.Fatal("client followed a log redirect")
			}
			tileRequests := 0
			for path := range requested {
				if strings.Contains(path, "/tile/") {
					tileRequests++
				}
			}
			if test.mode == "unavailable-partial" {
				for path := range requested {
					if full, _, partial := strings.Cut(path, ".p/"); partial && requested[full] {
						t.Fatalf("client fell back on a transient partial-tile failure: %#v", requested)
					}
				}
			}
			if (tileRequests != 0) != test.expectTiles {
				t.Fatalf("unexpected tile requests: %#v", requested)
			}
			if test.advance {
				if err != nil || refreshed.Head.Floor().RootHash != nextRoot ||
					refreshed.Head.Floor().TreeSize != newTileCheckpointSize ||
					refreshed.Head.Floor().ObservedAtSeconds != observed+2 ||
					!bytes.Equal(latest, refreshed.Note) {
					t.Fatalf("valid checkpoint advance failed: %v", err)
				}
				if test.mode == "partial-fallback" &&
					(!requested[fixtureTilePrefix+"/tile/0/003.p/9"] ||
						!requested[fixtureTilePrefix+"/tile/0/003"]) {
					t.Fatalf("the client did not fall back for the required tile: %#v", requested)
				}
			} else if test.name == "unchanged" {
				if err != nil || refreshed.Head.Floor() != floor {
					t.Fatalf("re-observation refreshed an unchanged head: %v", err)
				}
			} else if err == nil {
				t.Fatal("invalid refresh was accepted")
			}
			if previous.Floor() != floor {
				t.Fatal("a refresh changed the caller's retained checkpoint")
			}
		})
	}
}

func TestCheckpointTileURLBoundsAndIndex(t *testing.T) {
	if path := checkpointTileIndex(1_234_067); path != "x001/x234/067" {
		t.Fatalf("wrong C2SP tile index: %s", path)
	}
	_, key := checkpointSigner(t, "log.example/key")
	pin, err := NewCheckpointPin("log.example/log", key)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{
		"http://log.example/log", "https://", "https://login@log.example/log",
		"https://log.example/log?q=1", "https://log.example/log?",
		"https://log.example/log#", "https://log.example/" + strings.Repeat("a", maxCheckpointPrefixBytes),
	} {
		if _, err := NewCheckpointTileSource(prefix, pin, nil); err == nil {
			t.Errorf("invalid checkpoint prefix accepted: %q", prefix)
		}
	}
}
