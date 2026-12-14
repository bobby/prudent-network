package transparency

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxCheckpointPrefixBytes = 2048
	maxCheckpointTiles       = 128
	checkpointTileWidth      = 256
	checkpointRefreshTimeout = 30 * time.Second
)

var ErrCheckpointTile = errors.New("invalid or unavailable checkpoint tile")

// CheckpointTileSource fetches from one operator-pinned C2SP HTTPS prefix.
// The default trust roots are used when roots is nil.
type CheckpointTileSource struct {
	base   url.URL
	client *http.Client
	pin    CheckpointPin
}

func NewCheckpointTileSource(prefix string, pin CheckpointPin, roots *x509.CertPool) (*CheckpointTileSource, error) {
	if len(prefix) > maxCheckpointPrefixBytes || pin.verifier == nil {
		return nil, ErrCheckpointTile
	}
	base, err := url.Parse(prefix)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		base.ForceQuery || base.RawQuery != "" || strings.Contains(prefix, "#") || base.Opaque != "" {
		return nil, ErrCheckpointTile
	}
	if !strings.HasSuffix(base.Path, "/") {
		base.Path += "/"
		if base.RawPath != "" {
			base.RawPath += "/"
		}
	}
	if roots != nil {
		roots = roots.Clone()
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DisableCompression:     true,
			IdleConnTimeout:        checkpointRefreshTimeout,
			MaxResponseHeaderBytes: maxCheckpointBytes,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &CheckpointTileSource{*base, client, pin}, nil
}

// CheckpointRefresh contains the authenticated head and the exact signed note
// for independent retention. A failed refresh leaves the caller's floor intact.
type CheckpointRefresh struct {
	Head  TrustedCheckpoint
	Note  []byte
	proof [][32]byte
}

// Refresh rechecks the caller's clock around the fetch. The clock returns
// observed Unix seconds under the relying Site's time policy.
func (s *CheckpointTileSource) Refresh(ctx context.Context, previous TrustedCheckpoint,
	clock func() (uint64, error)) (CheckpointRefresh, error) {
	if !s.pin.accepts(previous) || clock == nil {
		return CheckpointRefresh{}, ErrCheckpoint
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointRefreshTimeout)
	defer cancel()
	started, err := clock()
	if err != nil {
		return CheckpointRefresh{}, err
	}
	if started < previous.floor.ObservedAtSeconds {
		return CheckpointRefresh{}, ErrCheckpoint
	}
	wire, status, err := s.get(ctx, "checkpoint", maxCheckpointBytes)
	if err != nil {
		return CheckpointRefresh{}, err
	}
	if status != http.StatusOK {
		return CheckpointRefresh{}, checkpointHTTPError(status)
	}
	next, err := s.pin.verify(wire, started)
	if err != nil {
		return CheckpointRefresh{}, err
	}
	oldSize := previous.floor.TreeSize
	if next.TreeSize < oldSize || (next.TreeSize == oldSize && next.RootHash != previous.floor.RootHash) {
		return CheckpointRefresh{}, ErrCheckpoint
	}
	var proof [][32]byte
	if oldSize > 0 && next.TreeSize > oldSize {
		proof, err = s.consistencyPath(ctx, oldSize, next.TreeSize)
		if err != nil {
			return CheckpointRefresh{}, err
		}
	}
	observed, err := clock()
	if err != nil {
		return CheckpointRefresh{}, err
	}
	if observed < started {
		return CheckpointRefresh{}, ErrCheckpoint
	}
	if err := ctx.Err(); err != nil {
		return CheckpointRefresh{}, err
	}
	next.ObservedAtSeconds = observed
	head, err := advanceCheckpoint(previous, next, proof)
	if err != nil {
		return CheckpointRefresh{}, err
	}
	return CheckpointRefresh{head, wire, proof}, nil
}

func (s *CheckpointTileSource) get(ctx context.Context, resource string, limit int) ([]byte, int, error) {
	target := s.base.JoinPath(resource)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, 0, ErrCheckpointTile
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := s.client.Do(request)
	if err != nil {
		return nil, 0, ErrCheckpointTile
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, response.StatusCode, nil
	}
	if response.ContentLength > int64(limit) {
		return nil, 0, ErrCheckpointTile
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(body) > limit {
		return nil, 0, ErrCheckpointTile
	}
	return body, response.StatusCode, nil
}

func checkpointHTTPError(status int) error {
	return fmt.Errorf("%w: HTTP status %d", ErrCheckpointTile, status)
}

type checkpointTile struct {
	level, index uint64
}

func (s *CheckpointTileSource) fetchTile(ctx context.Context, tile checkpointTile, width int) ([]byte, error) {
	full := fmt.Sprintf("tile/%d/%s", tile.level, checkpointTileIndex(tile.index))
	if width < checkpointTileWidth {
		body, status, err := s.get(ctx, fmt.Sprintf("%s.p/%d", full, width), 32*width)
		if err != nil {
			return nil, err
		}
		switch status {
		case http.StatusOK:
			if len(body) != 32*width {
				return nil, ErrCheckpointTile
			}
			return body, nil
		case http.StatusNotFound, http.StatusGone:
			// An older partial tile may have become a full tile.
		default:
			return nil, checkpointHTTPError(status)
		}
	}
	body, status, err := s.get(ctx, full, 32*checkpointTileWidth)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, checkpointHTTPError(status)
	}
	if len(body) != 32*checkpointTileWidth {
		return nil, ErrCheckpointTile
	}
	return body, nil
}

func checkpointTileIndex(index uint64) string {
	path := fmt.Sprintf("%03d", index%1000)
	for index /= 1000; index != 0; index /= 1000 {
		path = fmt.Sprintf("x%03d/%s", index%1000, path)
	}
	return path
}

func (s *CheckpointTileSource) consistencyPath(ctx context.Context, older, newer uint64) ([][32]byte, error) {
	var path [][32]byte
	tiles := make(map[checkpointTile][]byte)
	for _, span := range consistencyRanges(older, newer) {
		hash, err := s.rangeHash(ctx, span, newer, tiles)
		if err != nil {
			return nil, err
		}
		path = append(path, hash)
	}
	return path, nil
}

type checkpointRange struct {
	start, len uint64
}

// Plan the RFC 6962 subproof from its innermost range outward.
func consistencyRanges(oldSize, newSize uint64) []checkpointRange {
	var path []checkpointRange
	var start uint64
	for oldSize < newSize {
		split := uint64(1) << (bits.Len64(newSize-1) - 1)
		if oldSize <= split {
			path = append(path, checkpointRange{start + split, newSize - split})
			newSize = split
		} else {
			path = append(path, checkpointRange{start, split})
			start += split
			oldSize -= split
			newSize -= split
		}
	}
	if start != 0 {
		path = append(path, checkpointRange{start, newSize})
	}
	for left, right := 0, len(path)-1; left < right; left, right = left+1, right-1 {
		path[left], path[right] = path[right], path[left]
	}
	return path
}

func (s *CheckpointTileSource) rangeHash(ctx context.Context, span checkpointRange, treeSize uint64,
	tiles map[checkpointTile][]byte) ([32]byte, error) {
	var parts [][32]byte
	for span.len != 0 {
		height := bits.Len64(span.len) - 1
		width := uint64(1) << height
		level := uint64(height / 8)
		start := span.start >> (level * 8)
		tile := checkpointTile{level, start / checkpointTileWidth}
		data, cached := tiles[tile]
		if !cached {
			if len(tiles) >= maxCheckpointTiles {
				return [32]byte{}, ErrCheckpointTile
			}
			available := (treeSize >> (level * 8)) - tile.index*checkpointTileWidth
			var err error
			data, err = s.fetchTile(ctx, tile, int(min(available, checkpointTileWidth)))
			if err != nil {
				return [32]byte{}, err
			}
			tiles[tile] = data
		}
		low := int(start%checkpointTileWidth) * 32
		high := low + (1<<(height%8))*32
		if high > len(data) {
			return [32]byte{}, ErrCheckpointTile
		}
		parts = append(parts, perfectTileHash(data[low:high]))
		span.start += width
		span.len -= width
	}
	root := parts[len(parts)-1]
	for i := len(parts) - 2; i >= 0; i-- {
		root = checkpointParent(parts[i], root)
	}
	return root, nil
}

func perfectTileHash(data []byte) [32]byte {
	if len(data) == 32 {
		return [32]byte(data)
	}
	middle := len(data) / 2
	return checkpointParent(perfectTileHash(data[:middle]), perfectTileHash(data[middle:]))
}
