package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/storage"
)

func runBlobs(sub string, args []string, stdout, stderr io.Writer) (err error) {
	if sub != "gc" {
		return errUsage
	}
	fs := newFlagSet("blobs gc", stderr)
	olderThan := fs.Duration("older-than", 24*time.Hour, "")
	dryRun := fs.Bool("dry-run", false, "")
	if perr := parseFlags(fs, args, 0); perr != nil {
		return perr
	}
	if *olderThan < time.Hour {
		return usageError("-older-than must be at least 1h")
	}
	ctx := context.Background()
	db, blobs := gcStores()
	st, err := storage.Open(ctx, db)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { err = closeStore(st, err) }()
	bs, err := blob.Open(ctx, blobs)
	if err != nil {
		return fmt.Errorf("open blob store: %w", err)
	}
	sw, ok := bs.(blob.Sweeper)
	if !ok {
		return errors.New("this blob store cannot list and delete objects")
	}
	n, err := gcBlobs(ctx, st, sw, time.Now().Add(-*olderThan), *dryRun)
	verb := "deleted"
	if *dryRun {
		verb = "would be deleted"
	}
	emit(stdout, "%d unreferenced blobs %s\n", n, verb)
	return err
}

// gcStores returns the stores blobs gc works on. Deleting needs the database
// that refers to the files, so the ones inkless dev created are used only as
// a pair, when the environment names neither.
func gcStores() (db, blobs string) {
	if db, blobs = os.Getenv("INKLESS_DATABASE_URL"), os.Getenv("INKLESS_BLOB_URL"); db == "" && blobs == "" {
		return storeURLs()
	}
	return db, blobs
}

// gcBlobs deletes objects written before before that no document or
// artifact refers to. Put refreshes an object's write time, so a blob being
// uploaded again for a new document is not old enough to be deleted.
func gcBlobs(ctx context.Context, st storage.Store, sw blob.Sweeper, before time.Time, dryRun bool) (int, error) {
	n := 0
	err := sw.Walk(ctx, func(key string, written time.Time) error {
		if !written.Before(before) {
			return nil
		}
		var used bool
		if err := st.Tx(ctx, func(x storage.Tx) (err error) {
			used, err = x.BlobReferenced(ctx, strings.TrimPrefix(key, "sha256/"))
			return err
		}); err != nil || used {
			return err
		}
		n++
		if dryRun {
			return nil
		}
		return sw.Delete(ctx, key)
	})
	return n, err
}
