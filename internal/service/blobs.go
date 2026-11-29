package service

import (
	"context"
	"fmt"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/evidence"
)

// putBlob stores b in the blob store and returns its hex SHA-256.
func (s *Service) putBlob(ctx context.Context, b []byte) (string, error) {
	sum := evidence.SHA256Hex(b)
	if err := s.cfg.Blobs.Put(ctx, blob.Key(sum), b); err != nil {
		return "", fmt.Errorf("store blob: %w", err)
	}
	return sum, nil
}

// getBlob returns the bytes whose SHA-256 is sum, or legacy when a row
// written before the blob store still holds them. It fails if the stored
// bytes do not match sum.
func (s *Service) getBlob(ctx context.Context, sum string, legacy []byte) ([]byte, error) {
	if len(legacy) > 0 {
		return legacy, nil
	}
	b, err := s.cfg.Blobs.Get(ctx, blob.Key(sum))
	if err != nil {
		return nil, fmt.Errorf("read blob: %w", err)
	}
	if evidence.SHA256Hex(b) != sum {
		return nil, fmt.Errorf("read blob %s: stored bytes do not match their digest", sum)
	}
	return b, nil
}
