package signer

import (
	"context"
	"errors"
	"testing"

	"github.com/edgar4/inkless/storage"
)

type conflictStore struct {
	storage.Store
	calls int
}

func (s *conflictStore) Tx(context.Context, func(storage.Tx) error) error {
	s.calls++
	return storage.ErrConflict
}

func TestTxCapsConflictRetries(t *testing.T) {
	st := &conflictStore{}
	err := tx(context.Background(), st, func(storage.Tx) error { return nil })
	if !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("want ErrConflict, got %v", err)
	}
	if st.calls != maxTxAttempts {
		t.Fatalf("got %d attempts, want %d", st.calls, maxTxAttempts)
	}
}
