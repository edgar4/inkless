package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/edgar4/inkless/client"
)

// Run executes background jobs every interval until ctx ends.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick runs every job once.
func (s *Service) Tick(ctx context.Context) {
	for name, job := range map[string]func(context.Context) error{
		"expire":      s.ExpireDue,
		"finalize":    s.finalizePending,
		"webhooks":    s.DeliverWebhooks,
		"idempotency": s.pruneIdempotency,
	} {
		if err := job(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("job failed", "job", name, "err", err)
		}
	}
}

// ExpireDue moves open requests past expires_at to expired.
func (s *Service) ExpireDue(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT id FROM signing_requests WHERE state IN ('issued','partially_signed') AND expires_at <= $1 LIMIT 100`, s.now())
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		err := s.withRequest(ctx, "", id, func(t *rtx) error {
			if !t.open() || t.now.Before(t.r.ExpiresAt) {
				return nil
			}
			return t.end(client.StateExpired, client.EventRequestExpired, nil)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) finalizePending(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT id FROM signing_requests r WHERE state='completed'
		AND NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.request_id = r.id) LIMIT 10`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.Finalize(ctx, id); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
	}
	return nil
}

var webhookHTTP = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

type delivery struct {
	EventID, App, URL string
	Payload           []byte
	Attempts          int
	CreatedAt         time.Time
}

// DeliverWebhooks sends due deliveries in per-request sequence order.
// request.completed waits until the artifacts exist.
func (s *Service) DeliverWebhooks(ctx context.Context) error {
	return s.tx(ctx, func(tx pgx.Tx) error {
		now := s.now()
		rows, err := tx.Query(ctx, `SELECT d.event_id, d.application_id, a.webhook_url, d.payload, d.attempts, d.created_at
			FROM webhook_deliveries d JOIN applications a ON a.id = d.application_id JOIN events e ON e.id = d.event_id
			WHERE d.delivered_at IS NULL AND d.failed_at IS NULL AND d.next_attempt_at <= $1
			AND (d.type <> 'request.completed' OR EXISTS (SELECT 1 FROM artifacts x WHERE x.request_id = d.request_id))
			AND NOT EXISTS (SELECT 1 FROM webhook_deliveries p JOIN events pe ON pe.id = p.event_id
				WHERE p.request_id = d.request_id AND pe.seq < e.seq AND p.delivered_at IS NULL AND p.failed_at IS NULL)
			ORDER BY d.next_attempt_at LIMIT 20 FOR UPDATE OF d SKIP LOCKED`, now)
		if err != nil {
			return err
		}
		due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[delivery])
		if err != nil {
			return err
		}
		for _, d := range due {
			rows, err := tx.Query(ctx, `SELECT secret FROM webhook_secrets WHERE application_id=$1 AND (expires_at IS NULL OR expires_at > $2) ORDER BY id`, d.App, now)
			if err != nil {
				return err
			}
			secrets, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			sendErr := s.post(ctx, d, secrets)
			switch {
			case sendErr == nil:
				_, err = tx.Exec(ctx, `UPDATE webhook_deliveries SET attempts=attempts+1, delivered_at=$2, last_error='' WHERE event_id=$1`, d.EventID, now)
			case now.Sub(d.CreatedAt) >= WebhookWindow:
				_, err = tx.Exec(ctx, `UPDATE webhook_deliveries SET attempts=attempts+1, failed_at=$2, last_error=$3 WHERE event_id=$1`, d.EventID, now, sendErr.Error())
			default:
				delay := min(10*time.Second<<min(d.Attempts, 20), 6*time.Hour)
				_, err = tx.Exec(ctx, `UPDATE webhook_deliveries SET attempts=attempts+1, next_attempt_at=$2, last_error=$3 WHERE event_id=$1`, d.EventID, now.Add(delay), sendErr.Error())
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) post(ctx context.Context, d delivery, secrets []string) error {
	ts := s.Now()
	sig, err := client.SignWebhook(secrets, d.EventID, ts, d.Payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, bytes.NewReader(d.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Inkless-Webhooks/1")
	req.Header.Set("webhook-id", d.EventID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set("webhook-signature", sig)
	resp, err := webhookHTTP.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return nil
}
