package signer

import (
	"context"
	"crypto"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
)

// KeyOpener opens a signing key from a URL whose scheme selected the provider.
type KeyOpener func(ctx context.Context, u *url.URL) (crypto.Signer, error)

var (
	providersMu sync.RWMutex
	providers   = map[string]KeyOpener{}
)

func init() { RegisterKeyProvider("file", openFile) }

// RegisterKeyProvider makes a key provider available for URLs with the given
// scheme. It panics if the scheme is already registered.
func RegisterKeyProvider(scheme string, open KeyOpener) {
	providersMu.Lock()
	defer providersMu.Unlock()
	if _, dup := providers[scheme]; dup {
		panic("signer: key provider registered twice for scheme " + scheme)
	}
	providers[scheme] = open
}

// OpenKey opens the signing key named by raw, such as file:/run/secrets/seal.key,
// with the provider registered for its scheme.
func OpenKey(ctx context.Context, raw string) (crypto.Signer, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("signing key URL: %w", err)
	}
	providersMu.RLock()
	open := providers[u.Scheme]
	schemes := make([]string, 0, len(providers))
	for s := range providers {
		schemes = append(schemes, s)
	}
	providersMu.RUnlock()
	if open == nil {
		slices.Sort(schemes)
		return nil, fmt.Errorf("signing key URL: no provider for %q (registered: %s)", u.Scheme, strings.Join(schemes, ", "))
	}
	return open(ctx, u)
}

func openFile(_ context.Context, u *url.URL) (crypto.Signer, error) {
	path := u.Opaque
	if path == "" {
		path = u.Path
	}
	b, err := os.ReadFile(path) //nolint:gosec // path is operator configuration
	if err != nil {
		return nil, fmt.Errorf("signing key file: %w", err)
	}
	return ParseKey(b)
}
