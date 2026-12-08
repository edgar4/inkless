package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/edgar4/inkless/storage"
)

const (
	maxSignerSessions = 10
	maxSignerSends    = 10
	maxSignerFails    = 10
	// signerLimitsReset is how long after a signer's last counted activity
	// their counters start again from zero.
	signerLimitsReset = 24 * time.Hour
)

var errSignerLocked = errf(423, "signer_locked", "this signer is locked after too many wrong codes")

// signerLimits counts a signer's ceremony activity across all of their
// sessions on one request, so a fresh session does not reset the limits.
// Sessions counts opened links only.
type signerLimits struct {
	Sessions int       `json:"sessions"`
	Sends    int       `json:"sends"`
	Fails    int       `json:"fails"`
	Last     time.Time `json:"last"`
	now      time.Time
}

func limitsKey(requestID, ref string) string { return "signer-limits/" + requestID + "/" + ref }

func loadLimits(ctx context.Context, x storage.Tx, requestID, ref string, now time.Time) (*signerLimits, error) {
	l := &signerLimits{now: now}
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
	if !now.Before(l.Last.Add(signerLimitsReset)) {
		*l = signerLimits{now: now}
	}
	return l, nil
}

// saveLimits stores l and bumps the request's version, so concurrent
// changes to the same signer's counters conflict and retry instead of
// losing an increment.
func saveLimits(ctx context.Context, x storage.Tx, r *storage.Request, ref string, l *signerLimits) error {
	l.Last = l.now
	b, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("encode signer limits: %w", err)
	}
	if err := x.PutSetting(ctx, limitsKey(r.ID, ref), b); err != nil {
		return err
	}
	return x.UpdateRequest(ctx, r)
}

func signerLocked(ctx context.Context, x storage.Tx, requestID, ref string, now time.Time) error {
	l, err := loadLimits(ctx, x, requestID, ref, now)
	if err != nil {
		return err
	}
	if l.Fails >= maxSignerFails {
		return errSignerLocked
	}
	return nil
}
