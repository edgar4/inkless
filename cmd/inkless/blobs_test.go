package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/storage"
)

func TestBlobsGC(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("INKLESS_DATABASE_URL", "sqlite:"+filepath.Join(dir, "inkless.db"))
	t.Setenv("INKLESS_BLOB_URL", "file:"+filepath.Join(dir, "blobs"))
	ctx := context.Background()
	st := mustStore(t)
	app, err := service.New(st, service.Config{}).CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.Open(ctx, os.Getenv("INKLESS_BLOB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	put := func(s string, age time.Duration) string {
		sum := sha256.Sum256([]byte(s))
		hexSum := hex.EncodeToString(sum[:])
		if perr := bs.Put(ctx, blob.Key(hexSum), []byte(s)); perr != nil {
			t.Fatal(perr)
		}
		at := time.Now().Add(-age)
		if cerr := os.Chtimes(filepath.Join(dir, "blobs", blob.Key(hexSum)), at, at); cerr != nil {
			t.Fatal(cerr)
		}
		return hexSum
	}
	used, orphan, fresh := put("used", 48*time.Hour), put("orphan", 48*time.Hour), put("fresh", time.Minute)
	if err = st.Tx(ctx, func(x storage.Tx) error {
		return x.InsertDocument(ctx, storage.Document{ID: "doc_gc", ApplicationID: app.ApplicationID, SHA256: used, Size: 4, Pages: 1, CreatedAt: time.Now()}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"blobs", "gc", "-dry-run"}, {"blobs", "gc"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "1 unreferenced blobs") {
			t.Fatalf("%v: %d %q %q", args, code, out.String(), errOut.String())
		}
	}
	for sum, kept := range map[string]bool{used: true, orphan: false, fresh: true} {
		if _, err := bs.Get(ctx, blob.Key(sum)); (err == nil) != kept {
			t.Errorf("%s: kept %v, got %v", sum, kept, err)
		}
	}
	if code := run([]string{"blobs", "gc", "-older-than", "1m"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Errorf("a grace period under an hour must be refused: %d", code)
	}
}
