// Package disk registers the default blob driver for URLs of the form
// file:PATH (file:blobs, file:/var/lib/inkless/blobs). Objects are files
// named by their key below PATH. A disk store serves one Inkless instance
// only, unless PATH is on a shared file system with atomic rename.
package disk

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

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
	if old, err := os.ReadFile(path); err == nil && intact(key, old) { //nolint:gosec // key is validated as sha256/<hex>
		now := time.Now()
		if err = os.Chtimes(path, now, now); err != nil {
			return fmt.Errorf("disk: touch: %w", err)
		}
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

func intact(key string, data []byte) bool {
	sum := sha256.Sum256(data)
	return key == blob.Key(hex.EncodeToString(sum[:]))
}

func (s *store) Walk(ctx context.Context, fn func(key string, written time.Time) error) error {
	entries, err := os.ReadDir(filepath.Join(s.root, "sha256"))
	if err != nil {
		return fmt.Errorf("disk: list: %w", err)
	}
	for _, e := range entries {
		key := "sha256/" + e.Name()
		if blob.ValidKey(key) != nil {
			continue
		}
		info, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("disk: stat: %w", err)
		}
		if err = ctx.Err(); err != nil {
			return fmt.Errorf("disk: list: %w", err)
		}
		if err := fn(key, info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) Delete(_ context.Context, key string) error {
	if err := blob.ValidKey(key); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.root, key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("disk: delete: %w", err)
	}
	return nil
}

func (s *store) Get(_ context.Context, key string) ([]byte, error) {
	if err := blob.ValidKey(key); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(s.root, key)) //nolint:gosec // key is validated as sha256/<hex>
	if errors.Is(err, fs.ErrNotExist) {
		if _, serr := os.Stat(filepath.Join(s.root, "sha256")); serr != nil {
			return nil, fmt.Errorf("disk: the store's directory is gone: %w", serr)
		}
		return nil, blob.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("disk: open: %w", err)
	}
	defer func() { _ = f.Close() }()
	return blob.ReadAll(f)
}
