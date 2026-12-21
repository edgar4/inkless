package disk_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/blob/blobtest"
	_ "github.com/edgar4/inkless/blob/disk"
)

func TestConformance(t *testing.T) {
	blobtest.Run(t, func(t *testing.T) blob.Store {
		s, err := blob.Open(context.Background(), "file:"+filepath.Join(t.TempDir(), "blobs"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestPermissions(t *testing.T) {
	root := filepath.Join(t.TempDir(), "blobs")
	s, err := blob.Open(context.Background(), "file:"+root)
	if err != nil {
		t.Fatal(err)
	}
	key := blob.Key("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	if err = s.Put(context.Background(), key, nil); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{root: 0o700, filepath.Join(root, key): 0o600} {
		if fi, serr := os.Stat(path); serr != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v", path, fi, serr)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "sha256")); len(entries) != 1 {
		t.Errorf("leftover files: %v", entries)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := blob.Open(context.Background(), "file:"); err == nil {
		t.Error("empty path accepted")
	}
	if _, err := blob.Open(context.Background(), "ftp:x"); err == nil {
		t.Error("unknown scheme accepted")
	}
}

func TestPutRefreshesWriteTime(t *testing.T) {
	root := filepath.Join(t.TempDir(), "blobs")
	s, err := blob.Open(context.Background(), "file:"+root)
	if err != nil {
		t.Fatal(err)
	}
	key := blob.Key("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
	if err = s.Put(context.Background(), key, nil); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err = os.Chtimes(filepath.Join(root, key), old, old); err != nil {
		t.Fatal(err)
	}
	if err = s.Put(context.Background(), key, nil); err != nil {
		t.Fatal(err)
	}
	if fi, serr := os.Stat(filepath.Join(root, key)); serr != nil || fi.ModTime().Before(time.Now().Add(-time.Minute)) {
		t.Fatalf("an existing object put again must look freshly written: %v %v", fi.ModTime(), serr)
	}
}

func TestGetWithoutDirectory(t *testing.T) {
	root := filepath.Join(t.TempDir(), "blobs")
	s, err := blob.Open(context.Background(), "file:"+root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	_, err = s.Get(context.Background(), blob.Key("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
	if err == nil || errors.Is(err, blob.ErrNotFound) {
		t.Fatalf("a missing directory must not look like a missing object: %v", err)
	}
}
