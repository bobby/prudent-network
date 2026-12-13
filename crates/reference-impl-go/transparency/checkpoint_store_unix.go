//go:build linux || darwin

package transparency

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	checkpointStateName     = "checkpoint.json"
	checkpointLockName      = ".checkpoint.lock"
	checkpointStateVersion  = 1
	maxCheckpointStateBytes = 32 * 1024
)

var (
	ErrCheckpointStore      = errors.New("invalid protected checkpoint storage")
	ErrCheckpointContinuity = errors.New("checkpoint differs from the independently retained floor")
)

// CheckpointStore retains the current signed head in a protected directory.
// An independently held exact floor is required for every decision and update.
type CheckpointStore struct {
	pin       CheckpointPin
	directory *os.File
	lifecycle sync.RWMutex
}

type checkpointState struct {
	Version int             `json:"v"`
	Floor   CheckpointFloor `json:"floor"`
	Note    []byte          `json:"note"`
}

// InitializeCheckpointStore provisions the first independently retained floor.
// It refuses to replace an existing head.
func InitializeCheckpointStore(directory string, pin CheckpointPin, note []byte, floor CheckpointFloor) error {
	if _, err := pin.Restore(note, floor); err != nil {
		return err
	}
	dir, err := openCheckpointDirectory(directory)
	if err != nil {
		return err
	}
	store := &CheckpointStore{pin: pin, directory: dir}
	defer store.Close()
	return store.withLock(unix.LOCK_EX, true, func(descriptor int) error {
		file, err := openCheckpointFile(descriptor, checkpointStateName, unix.O_RDONLY)
		if err == nil {
			file.Close()
			return os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return writeCheckpointState(dir, descriptor, checkpointState{checkpointStateVersion, floor, note})
	})
}

// OpenCheckpointStore reauthenticates existing state against the exact floor.
// Normal opens never initialize state.
func OpenCheckpointStore(directory string, pin CheckpointPin, expected CheckpointFloor) (*CheckpointStore, error) {
	dir, err := openCheckpointDirectory(directory)
	if err != nil {
		return nil, err
	}
	store := &CheckpointStore{pin: pin, directory: dir}
	if _, err := store.Current(expected); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}

func (s *CheckpointStore) Close() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.directory == nil {
		return nil
	}
	err := s.directory.Close()
	s.directory = nil
	return err
}

func (s *CheckpointStore) Current(expected CheckpointFloor) (TrustedCheckpoint, error) {
	var head TrustedCheckpoint
	err := s.withLock(unix.LOCK_SH, false, func(descriptor int) error {
		var err error
		head, err = s.readHead(descriptor, expected)
		return err
	})
	return head, err
}

// Advance verifies a signed append-only observation against the committed head,
// then replaces it atomically. An unchanged observation keeps its old time.
func (s *CheckpointStore) Advance(expected CheckpointFloor, note []byte, proof [][32]byte,
	observedAtSeconds uint64) (TrustedCheckpoint, error) {
	var accepted TrustedCheckpoint
	err := s.withLock(unix.LOCK_EX, false, func(descriptor int) error {
		previous, err := s.readHead(descriptor, expected)
		if err != nil {
			return err
		}
		next, err := s.pin.Observe(previous, note, proof, observedAtSeconds)
		if err != nil {
			return err
		}
		if next.floor != previous.floor {
			record := checkpointState{checkpointStateVersion, next.floor, note}
			if err := writeCheckpointState(s.directory, descriptor, record); err != nil {
				return err
			}
		}
		accepted = next
		return nil
	})
	return accepted, err
}

// Refresh fetches without holding a store lock and then verifies again against
// the exact committed predecessor. The caller retains the returned floor
// independently before using it for subsequent decisions.
func (s *CheckpointStore) Refresh(ctx context.Context, source *CheckpointTileSource, expected CheckpointFloor,
	clock func() (uint64, error)) (TrustedCheckpoint, error) {
	if source == nil || source.pin.logID != s.pin.logID || source.pin.origin != s.pin.origin {
		return TrustedCheckpoint{}, ErrCheckpointStore
	}
	previous, err := s.Current(expected)
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	candidate, err := source.Refresh(ctx, previous, clock)
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	if err := ctx.Err(); err != nil {
		return TrustedCheckpoint{}, err
	}
	return s.Advance(expected, candidate.Note, candidate.proof, candidate.Head.floor.ObservedAtSeconds)
}

func openCheckpointDirectory(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) ||
		stat.Mode&0o077 != 0 {
		unix.Close(fd)
		return nil, ErrCheckpointStore
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openCheckpointFile(directory int, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(directory, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 || stat.Nlink != 1 {
		unix.Close(fd)
		return nil, ErrCheckpointStore
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (s *CheckpointStore) withLock(mode int, initialize bool, operation func(int) error) error {
	s.lifecycle.RLock()
	defer s.lifecycle.RUnlock()
	if s.directory == nil {
		return os.ErrClosed
	}
	descriptor := int(s.directory.Fd())
	flags := unix.O_RDWR
	if initialize {
		flags |= unix.O_CREAT
	}
	lock, err := openCheckpointFile(descriptor, checkpointLockName, flags)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), mode); err != nil {
		return err
	}
	return operation(descriptor)
}

func (s *CheckpointStore) readHead(directory int, expected CheckpointFloor) (TrustedCheckpoint, error) {
	file, err := openCheckpointFile(directory, checkpointStateName, unix.O_RDONLY)
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	defer file.Close()
	wire, err := io.ReadAll(io.LimitReader(file, maxCheckpointStateBytes+1))
	if err != nil {
		return TrustedCheckpoint{}, err
	}
	var record checkpointState
	if len(wire) > maxCheckpointStateBytes || json.Unmarshal(wire, &record) != nil ||
		record.Version != checkpointStateVersion {
		return TrustedCheckpoint{}, ErrCheckpointStore
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(wire, canonical) {
		return TrustedCheckpoint{}, ErrCheckpointStore
	}
	if record.Floor != expected {
		return TrustedCheckpoint{}, ErrCheckpointContinuity
	}
	return s.pin.Restore(record.Note, expected)
}

func writeCheckpointState(directory *os.File, descriptor int, record checkpointState) error {
	wire, err := json.Marshal(record)
	if err != nil || len(wire) > maxCheckpointStateBytes {
		return ErrCheckpointStore
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temporary := ".checkpoint-" + hex.EncodeToString(suffix[:])
	file, err := openCheckpointFile(descriptor, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(descriptor, temporary, 0)
	_, writeErr := file.Write(wire)
	syncErr := file.Sync()
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		return err
	}
	if err := unix.Renameat(descriptor, temporary, descriptor, checkpointStateName); err != nil {
		return err
	}
	return directory.Sync()
}
