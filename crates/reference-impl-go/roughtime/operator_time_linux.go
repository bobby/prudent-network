//go:build linux

package roughtime

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxOperatorTimeBytes = 1024
	operatorTimeTimeout  = 2 * time.Second
)

var (
	ErrOperatorSocket      = errors.New("authenticated time requires a private absolute operator socket")
	ErrOperatorUnavailable = errors.New("operator time observation unavailable")
	ErrOperatorObservation = errors.New("invalid operator time observation")
	ErrTimeNamespace       = errors.New("operator and consumer require the same Linux time namespace")
)

type operatorObservation struct {
	Namespace  *uint64 `json:"time_namespace"`
	EarliestMS *uint64 `json:"earliest_ms"`
	LatestMS   *uint64 `json:"latest_ms"`
	ReceivedMS *uint64 `json:"received_at_ms"`
	OldestMS   *uint64 `json:"oldest_at_ms"`
	MaxAgeMS   *uint64 `json:"max_elapsed_ms"`
	MaxWidthMS *uint64 `json:"max_width_ms"`
	DriftPPM   *uint32 `json:"max_drift_ppm"`
}

// OperatorHoldover projects a live local anchor using the original
// suspend-inclusive clock budget. A new process loads its own anchor.
type OperatorHoldover struct {
	measurement Measurement
	elapsed     func() (uint64, error)
	last        atomic.Uint64
}

// LoadOperatorTime imports an anchor from the configured private time publisher
// on this host. It uses the publisher's original observation and conditions.
// The path and its containing directory must belong to a trusted operator.
func LoadOperatorTime(ctx context.Context, socket string) (*OperatorHoldover, error) {
	return loadOperatorTime(ctx, socket, bootElapsedMS)
}

func loadOperatorTime(ctx context.Context, socket string, elapsed func() (uint64, error)) (*OperatorHoldover, error) {
	if !filepath.IsAbs(socket) || !privateOperatorPath(socket, os.ModeSocket) ||
		!privateOperatorPath(filepath.Dir(socket), os.ModeDir) {
		return nil, ErrOperatorSocket
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxOperatorTimeBytes,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   operatorTimeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/authority-time", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, ErrOperatorUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, ErrOperatorUnavailable
	}
	if response.ContentLength > maxOperatorTimeBytes {
		return nil, ErrOperatorObservation
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxOperatorTimeBytes+1))
	if err != nil {
		return nil, ErrOperatorUnavailable
	}
	if len(body) > maxOperatorTimeBytes {
		return nil, ErrOperatorObservation
	}
	namespace, err := currentTimeNamespace()
	if err != nil {
		return nil, err
	}
	return holdoverFromOperatorObservation(body, namespace, elapsed)
}

func privateOperatorPath(path string, kind os.FileMode) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().Type() == kind && info.Mode().Perm()&0077 == 0
}

func currentTimeNamespace() (uint64, error) {
	var stat unix.Stat_t
	if err := unix.Stat("/proc/self/ns/time", &stat); err != nil {
		return 0, ErrTimeNamespace
	}
	return stat.Ino, nil
}

func bootElapsedMS() (uint64, error) {
	var at unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &at); err != nil || at.Sec < 0 || at.Nsec < 0 {
		return 0, ErrElapsed
	}
	subsecond := uint64(at.Nsec) / 1_000_000
	if uint64(at.Sec) > (math.MaxUint64-subsecond)/1_000 {
		return 0, ErrElapsed
	}
	return uint64(at.Sec)*1_000 + subsecond, nil
}

func holdoverFromOperatorObservation(body []byte, namespace uint64, elapsed func() (uint64, error)) (*OperatorHoldover, error) {
	var anchor operatorObservation
	if err := json.Unmarshal(body, &anchor, json.RejectUnknownMembers(true)); err != nil ||
		anchor.Namespace == nil || anchor.EarliestMS == nil || anchor.LatestMS == nil ||
		anchor.ReceivedMS == nil || anchor.OldestMS == nil || anchor.MaxAgeMS == nil ||
		anchor.MaxWidthMS == nil || anchor.DriftPPM == nil {
		return nil, ErrOperatorObservation
	}
	if *anchor.Namespace != namespace {
		return nil, ErrTimeNamespace
	}
	if *anchor.EarliestMS > *anchor.LatestMS || *anchor.OldestMS > *anchor.ReceivedMS ||
		*anchor.MaxAgeMS == 0 || *anchor.MaxWidthMS == 0 || uint64(*anchor.DriftPPM) >= driftScale {
		return nil, ErrOperatorObservation
	}
	h := &OperatorHoldover{
		measurement: Measurement{
			bounds:      Interval{*anchor.EarliestMS, *anchor.LatestMS},
			oldestMS:    *anchor.OldestMS,
			completedMS: *anchor.ReceivedMS,
			limits:      MeasurementLimits{MaxAgeMS: *anchor.MaxAgeMS, MaxWidthMS: *anchor.MaxWidthMS, DriftPPM: *anchor.DriftPPM},
		},
		elapsed: elapsed,
	}
	h.last.Store(*anchor.ReceivedMS)
	if _, err := h.IntervalWithMargin(0); err != nil {
		return nil, err
	}
	return h, nil
}

// IntervalWithMargin checks the current interval and that the anchor remains
// usable through the requested shutdown margin. It only returns the current
// interval, never a projection purporting to be current time in the future.
func (h *OperatorHoldover) IntervalWithMargin(marginMS uint64) (Interval, error) {
	floor := h.last.Load()
	now, err := h.elapsed()
	if err != nil || now < floor {
		return Interval{}, ErrElapsed
	}
	for !h.last.CompareAndSwap(floor, now) {
		floor = h.last.Load()
		now = max(now, floor)
	}
	if marginMS > math.MaxUint64-now {
		return Interval{}, ErrBounds
	}
	if marginMS != 0 {
		if _, err := h.measurement.IntervalAt(now + marginMS); err != nil {
			return Interval{}, err
		}
	}
	return h.measurement.IntervalAt(now)
}
