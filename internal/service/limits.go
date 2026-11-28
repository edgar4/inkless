package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/edgar4/inkless/storage"
)

const (
	maxSignerSessions = 10
	maxSignerSends    = 10
	maxSignerFails    = 10
)

var errSignerLocked = errf(423, "signer_locked", "this signer is locked after too many wrong codes")

// signerLimits counts a signer's ceremony activity across all of their
// sessions on one request, so a fresh session does not reset the limits.
type signerLimits struct {
	Sessions int `json:"sessions"`
	Sends    int `json:"sends"`
	Fails    int `json:"fails"`
}

func limitsKey(requestID, ref string) string { return "signer-limits/" + requestID + "/" + ref }

func loadLimits(ctx context.Context, x storage.Tx, requestID, ref string) (*signerLimits, error) {
	l := &signerLimits{}
	b, err := x.Setting(ctx, limitsKey(requestID, ref))
	if errors.Is(err, storage.ErrNotFound) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, l); err != nil {
		return nil, fmt.Errorf("decode signer limits: %w", err)
	}
	return l, nil
}

// saveLimits stores l and bumps the request's version, so concurrent
// changes to the same signer's counters conflict and retry instead of
// losing an increment.
func saveLimits(ctx context.Context, x storage.Tx, r *storage.Request, ref string, l *signerLimits) error {
	b, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("encode signer limits: %w", err)
	}
	if err := x.PutSetting(ctx, limitsKey(r.ID, ref), b); err != nil {
		return err
	}
	return x.UpdateRequest(ctx, r)
}

func signerLocked(ctx context.Context, x storage.Tx, requestID, ref string) error {
	l, err := loadLimits(ctx, x, requestID, ref)
	if err != nil {
		return err
	}
	if l.Fails >= maxSignerFails {
		return errSignerLocked
	}
	return nil
}
