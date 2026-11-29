// Package disk registers the default blob driver for URLs of the form
// file:PATH (file:blobs, file:/var/lib/inkless/blobs). Objects are files
// named by their key below PATH. A disk store serves one Inkless instance
// only, unless PATH is on a shared file system with atomic rename.
package disk

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/edgar4/inkless/blob"
)

func init() { blob.Register("file", Open) }

type store struct{ root string }

// Open opens or creates the directory named by u.
func Open(_ context.Context, u string) (blob.Store, error) {
	root := strings.TrimPrefix(strings.TrimPrefix(u, "file:"), "//")
	if root == "" {
		return nil, errors.New("disk: empty path")
	}
	if err := os.MkdirAll(filepath.Join(root, "sha256"), 0o700); err != nil {
		return nil, fmt.Errorf("disk: create %s: %w", root, err)
	}
	return &store{root: root}, nil
}

func (s *store) Put(_ context.Context, key string, data []byte) error {
	if err := blob.ValidKey(key); err != nil {
		return err
	}
	path := filepath.Join(s.root, key)
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return fmt.Errorf("disk: create temp file: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("disk: write: %w", err)
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("disk: sync: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("disk: close: %w", err)
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("disk: rename: %w", err)
	}
	d, err := os.Open(dir) //nolint:gosec // dir is the store root plus a validated key prefix
	if err != nil {
		return fmt.Errorf("disk: open directory: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err = d.Sync(); err != nil {
		return fmt.Errorf("disk: sync directory: %w", err)
	}
	return nil
}

func (s *store) Get(_ context.Context, key string) ([]byte, error) {
	if err := blob.ValidKey(key); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(s.root, key)) //nolint:gosec // key is validated as sha256/<hex>
	if errors.Is(err, fs.ErrNotExist) {
		return nil, blob.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("disk: open: %w", err)
	}
	defer func() { _ = f.Close() }()
	return blob.ReadAll(f)
}
