// Package blob defines the object store that holds PDFs and artifacts, and a
// registry of drivers selected by URL scheme. Drivers register themselves
// from init, as database/sql drivers do; import them for their side effect
// (for example blob/disk).
//
// # Stability
//
// This package is for driver authors and the Inkless service itself. It may
// change incompatibly until v1.
//
// # Contract
//
// A Store is safe for concurrent use. Objects are addressed by content:
// the key of an object is Key of the hex SHA-256 of its bytes, and drivers
// accept only keys of that form. An object is replaced only by a Put of the
// same key, which repairs stored bytes that no longer match it. The caller
// verifies every Get against its key and fails closed on a mismatch.
package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	// ErrNotFound is returned by Get when the key does not exist.
	ErrNotFound = errors.New("blob: not found")
	// ErrTooLarge is returned by Get when an object exceeds MaxSize.
	ErrTooLarge = errors.New("blob: object too large")
	// ErrInvalidKey is returned for keys that are not content addresses.
	ErrInvalidKey = errors.New("blob: invalid key")
)

// DefaultURL is used when no blob URL is configured: a directory named
// blobs in the working directory.
const DefaultURL = "file:blobs"

// MaxSize is the largest object Get returns.
const MaxSize = 64 << 20

// Store holds immutable objects by content address.
type Store interface {
	// Put stores data under key and sets its write time to now. Putting an
	// existing key keeps intact bytes and replaces damaged ones.
	Put(ctx context.Context, key string, data []byte) error
	// Get returns the object stored under key, or ErrNotFound.
	Get(ctx context.Context, key string) ([]byte, error)
}

// Sweeper is implemented by stores that can list and delete objects, so
// that objects nothing refers to can be removed.
type Sweeper interface {
	// Walk calls fn with the key and last write time of every object.
	Walk(ctx context.Context, fn func(key string, written time.Time) error) error
	// Delete removes the object under key. A missing key is not an error.
	Delete(ctx context.Context, key string) error
}

var keyPattern = regexp.MustCompile(`^sha256/[0-9a-f]{64}$`)

// Key returns the key of the object whose SHA-256 is sha256Hex.
func Key(sha256Hex string) string { return "sha256/" + sha256Hex }

// ValidKey returns ErrInvalidKey unless key has the form sha256/<64 lowercase
// hex digits>.
func ValidKey(key string) error {
	if !keyPattern.MatchString(key) {
		return ErrInvalidKey
	}
	return nil
}

// ReadAll reads r to the end and returns ErrTooLarge if it holds more than
// MaxSize bytes.
func ReadAll(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read object: %w", err)
	}
	if len(b) > MaxSize {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Opener opens a store from a URL whose scheme selected the driver.
type Opener func(ctx context.Context, url string) (Store, error)

var (
	mu      sync.RWMutex
	drivers = map[string]Opener{}
)

// Register makes a driver available for URLs with the given scheme. It
// panics if the scheme is already registered.
func Register(scheme string, open Opener) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := drivers[scheme]; dup {
		panic("blob: driver registered twice for scheme " + scheme)
	}
	drivers[scheme] = open
}

// Drivers returns the registered schemes.
func Drivers() []string {
	mu.RLock()
	defer mu.RUnlock()
	var out []string
	for k := range drivers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Open opens the store for url (DefaultURL if empty) with the driver
// registered for its scheme.
func Open(ctx context.Context, url string) (Store, error) {
	if url == "" {
		url = DefaultURL
	}
	scheme, _, ok := strings.Cut(url, ":")
	mu.RLock()
	open := drivers[scheme]
	mu.RUnlock()
	if !ok || open == nil {
		return nil, fmt.Errorf("blob: no driver for %q (registered: %s)", scheme, strings.Join(Drivers(), ", "))
	}
	return open(ctx, url)
}
