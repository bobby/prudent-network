//go:build linux || darwin

// Package protectedfile provides locked, atomic local records on Linux and Darwin.
package protectedfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var ErrProtection = errors.New("invalid protected record")

type Store struct {
	directory      *os.File
	name, lockName string
	maxSize        int
	lifecycle      sync.RWMutex
}

func Open(directory, name, lockName string, maxSize int) (*Store, error) {
	dir, err := openDirectory(directory)
	if err != nil {
		return nil, err
	}
	return &Store{directory: dir, name: name, lockName: lockName, maxSize: maxSize}, nil
}

func (s *Store) Close() error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.directory == nil {
		return nil
	}
	err := s.directory.Close()
	s.directory = nil
	return err
}

func (s *Store) Initialize(wire []byte) error {
	return s.withLock(unix.LOCK_EX, true, 0, func(record *Record) error {
		file, err := openFile(record.descriptor, s.name, unix.O_RDONLY)
		if err == nil {
			file.Close()
			return os.ErrExist
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return record.Write(wire)
	})
}

// WithLock invokes operation while the record is locked. A Record is valid
// only during its callback.
func (s *Store) WithLock(exclusive bool, operation func(*Record) error) error {
	if exclusive {
		return s.withLock(unix.LOCK_EX, false, 0, operation)
	}
	return s.withLock(unix.LOCK_SH, false, 0, operation)
}

// WithLockFor bounds lock acquisition. The time spent in operation is
// governed by the caller and by the underlying filesystem.
func (s *Store) WithLockFor(exclusive bool, timeout time.Duration, operation func(*Record) error) error {
	if timeout <= 0 {
		return os.ErrDeadlineExceeded
	}
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	return s.withLock(mode, false, timeout, operation)
}

type Record struct {
	store      *Store
	descriptor int
	writable   bool
}

func (r *Record) Read() ([]byte, error) {
	file, err := openFile(r.descriptor, r.store.name, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	wire, err := io.ReadAll(io.LimitReader(file, int64(r.store.maxSize)+1))
	if err == nil && len(wire) > r.store.maxSize {
		return nil, ErrProtection
	}
	return wire, err
}

func (r *Record) Write(wire []byte) error {
	if !r.writable || len(wire) > r.store.maxSize {
		return ErrProtection
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temporary := ".pending-" + hex.EncodeToString(suffix[:])
	file, err := openFile(r.descriptor, temporary, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(r.descriptor, temporary, 0)
	_, writeErr := file.Write(wire)
	syncErr := file.Sync()
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		return err
	}
	if err := unix.Renameat(r.descriptor, temporary, r.descriptor, r.store.name); err != nil {
		return err
	}
	return r.store.directory.Sync()
}

func openDirectory(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) ||
		stat.Mode&0o077 != 0 {
		unix.Close(fd)
		return nil, ErrProtection
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openFile(directory int, name string, flags int) (*os.File, error) {
	fd, err := unix.Openat(directory, name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) ||
		stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 || stat.Nlink != 1 {
		unix.Close(fd)
		return nil, ErrProtection
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (s *Store) withLock(mode int, initialize bool, timeout time.Duration, operation func(*Record) error) error {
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
	lock, err := openFile(descriptor, s.lockName, flags)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(int(lock.Fd()), mode, timeout); err != nil {
		return err
	}
	return operation(&Record{store: s, descriptor: descriptor, writable: mode == unix.LOCK_EX})
}

func lockFile(fd, mode int, timeout time.Duration) error {
	if timeout == 0 {
		return unix.Flock(fd, mode)
	}
	deadline := time.Now().Add(timeout)
	for {
		err := unix.Flock(fd, mode|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return os.ErrDeadlineExceeded
		}
		time.Sleep(min(remaining, 5*time.Millisecond))
		if time.Until(deadline) <= 0 {
			return os.ErrDeadlineExceeded
		}
	}
}
