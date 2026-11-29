package service

import (
	"context"
	"errors"
	"testing"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/evidence"
)

type memBlobs map[string][]byte

func (m memBlobs) Put(_ context.Context, key string, data []byte) error {
	m[key] = data
	return nil
}

func (m memBlobs) Get(_ context.Context, key string) ([]byte, error) {
	b, ok := m[key]
	if !ok {
		return nil, blob.ErrNotFound
	}
	return b, nil
}

func TestBlobs(t *testing.T) {
	ctx := context.Background()
	m := memBlobs{}
	s := &Service{cfg: Config{Blobs: m}}
	sum, err := s.putBlob(ctx, []byte("synthetic"))
	if err != nil || sum != evidence.SHA256Hex([]byte("synthetic")) {
		t.Fatalf("%s %v", sum, err)
	}
	if b, gerr := s.getBlob(ctx, sum, nil); gerr != nil || string(b) != "synthetic" {
		t.Fatalf("%q %v", b, gerr)
	}
	if b, gerr := s.getBlob(ctx, "00", []byte("legacy")); gerr != nil || string(b) != "legacy" {
		t.Fatalf("legacy bytes must be used when the row holds them: %q %v", b, gerr)
	}
	if _, gerr := s.getBlob(ctx, evidence.SHA256Hex([]byte("other")), nil); !errors.Is(gerr, blob.ErrNotFound) {
		t.Fatalf("missing blob: %v", gerr)
	}
	m[blob.Key(sum)] = []byte("tampered")
	if _, gerr := s.getBlob(ctx, sum, nil); gerr == nil {
		t.Fatal("a blob that does not match its digest must fail closed")
	}
}
