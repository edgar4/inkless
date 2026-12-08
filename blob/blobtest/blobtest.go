// Package blobtest is the conformance suite every blob driver must pass.
package blobtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/edgar4/inkless/blob"
)

func object(s string) (key string, data []byte) {
	sum := sha256.Sum256([]byte(s))
	return blob.Key(hex.EncodeToString(sum[:])), []byte(s)
}

// Run runs the suite against the store returned by open. The suite writes
// only synthetic objects.
func Run(t *testing.T, open func(t *testing.T) blob.Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("put and get", func(t *testing.T) {
		s := open(t)
		key, data := object("synthetic " + t.Name())
		if err := s.Put(ctx, key, data); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, key)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%q %v", got, err)
		}
	})

	t.Run("empty object", func(t *testing.T) {
		s := open(t)
		key, _ := object("")
		if err := s.Put(ctx, key, nil); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Get(ctx, key); err != nil || len(got) != 0 {
			t.Fatalf("%q %v", got, err)
		}
	})

	t.Run("put is idempotent", func(t *testing.T) {
		s := open(t)
		key, data := object("synthetic " + t.Name())
		for range 2 {
			if err := s.Put(ctx, key, data); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := s.Get(ctx, key); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%q %v", got, err)
		}
	})

	t.Run("put repairs damaged bytes", func(t *testing.T) {
		s := open(t)
		key, data := object("synthetic " + t.Name())
		if err := s.Put(ctx, key, []byte("damaged")); err != nil {
			t.Fatal(err)
		}
		if err := s.Put(ctx, key, data); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Get(ctx, key); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%q %v", got, err)
		}
	})

	t.Run("walk and delete", func(t *testing.T) {
		s := open(t)
		sw, ok := s.(blob.Sweeper)
		if !ok {
			t.Skip("the store does not implement blob.Sweeper")
		}
		key, data := object("synthetic " + t.Name())
		before := time.Now().Add(-time.Minute)
		if err := s.Put(ctx, key, data); err != nil {
			t.Fatal(err)
		}
		var written time.Time
		if err := sw.Walk(ctx, func(k string, at time.Time) error {
			if k == key {
				written = at
			}
			return nil
		}); err != nil || written.Before(before) {
			t.Fatalf("walk: %v %v", written, err)
		}
		for range 2 {
			if err := sw.Delete(ctx, key); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.Get(ctx, key); !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("after delete: %v", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		s := open(t)
		key, _ := object("synthetic missing " + t.Name())
		if _, err := s.Get(ctx, key); !errors.Is(err, blob.ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("concurrent puts and gets", func(t *testing.T) {
		s := open(t)
		key, data := object("synthetic " + t.Name())
		var wg sync.WaitGroup
		errs := make(chan error, 16)
		for range 16 {
			wg.Go(func() {
				if err := s.Put(ctx, key, data); err != nil {
					errs <- err
					return
				}
				if got, err := s.Get(ctx, key); err != nil || !bytes.Equal(got, data) {
					errs <- errors.Join(err, errors.New("wrong bytes"))
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
	})

	t.Run("key validation", func(t *testing.T) {
		s := open(t)
		_, data := object("synthetic")
		sum := hex.EncodeToString(make([]byte, 32))
		for _, key := range []string{
			"", "sha256", "sha256/", "sha256/abc", "../" + blob.Key(sum), blob.Key(sum) + "/..",
			"sha256/../../" + sum, "/" + blob.Key(sum), "md5/" + sum, blob.Key(sum[:63] + "G"), blob.Key(sum + "0"),
			blob.Key(sum) + "\n",
		} {
			if err := s.Put(ctx, key, data); !errors.Is(err, blob.ErrInvalidKey) {
				t.Errorf("Put(%q): %v", key, err)
			}
			if _, err := s.Get(ctx, key); !errors.Is(err, blob.ErrInvalidKey) {
				t.Errorf("Get(%q): %v", key, err)
			}
		}
	})
}
