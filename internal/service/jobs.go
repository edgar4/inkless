package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/storage"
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
	for _, job := range []struct {
		name string
		run  func(context.Context) error
	}{{"expire", s.ExpireDue}, {"finalize", s.finalizePending}, {"webhooks", s.DeliverWebhooks}, {"idempotency", s.pruneIdempotency}} {
		if err := job.run(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("job failed", "job", job.name, "err", err)
		}
	}
}

func (s *Service) ids(ctx context.Context, list func(storage.Tx) ([]string, error)) ([]string, error) {
	var ids []string
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		ids, err = list(x)
		return err
	})
	return ids, err
}

// ExpireDue moves open requests past expires_at to expired.
func (s *Service) ExpireDue(ctx context.Context) error {
	ids, err := s.ids(ctx, func(x storage.Tx) ([]string, error) { return x.OverdueRequests(ctx, s.now(), 100) })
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
	ids, err := s.ids(ctx, func(x storage.Tx) ([]string, error) { return x.UnsealedRequests(ctx, 10) })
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

const webhookLease = 2 * time.Minute

// DeliverWebhooks sends due deliveries in per-request sequence order.
// request.completed waits until the artifacts exist. Each delivery is
// claimed with a lease before sending, so instances never send it twice
// at once.
func (s *Service) DeliverWebhooks(ctx context.Context) error {
	var due []storage.Delivery
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		due, err = x.DueDeliveries(ctx, s.now(), 20)
		return err
	})
	if err != nil {
		return err
	}
	for _, d := range due {
		var url string
		var secrets []string
		lease := s.now().Add(webhookLease)
		err := s.db.Tx(ctx, func(x storage.Tx) error {
			a, err := x.Application(ctx, d.ApplicationID)
			if err != nil {
				return err
			}
			ws, err := x.WebhookSecrets(ctx, d.ApplicationID, s.now())
			if err != nil {
				return err
			}
			url, secrets = a.WebhookURL, nil
			for _, w := range ws {
				secrets = append(secrets, w.Secret)
			}
			c := d
			c.NextAttemptAt = lease
			return x.UpdateDelivery(ctx, &c, d.NextAttemptAt)
		})
		if errors.Is(err, storage.ErrConflict) {
			continue
		}
		if err != nil {
			return err
		}
		sendErr := s.post(ctx, d, url, secrets)
		now := s.now()
		rec := d
		rec.Attempts++
		switch {
		case sendErr == nil:
			rec.DeliveredAt, rec.LastError = &now, ""
		case now.Sub(d.CreatedAt) >= WebhookWindow:
			rec.FailedAt, rec.LastError = &now, sendErr.Error()
		default:
			rec.NextAttemptAt, rec.LastError = now.Add(min(10*time.Second<<min(d.Attempts, 20), 6*time.Hour)), sendErr.Error()
		}
		err = s.db.Tx(ctx, func(x storage.Tx) error { return x.UpdateDelivery(ctx, &rec, lease) })
		if err != nil && !errors.Is(err, storage.ErrConflict) {
			return err
		}
	}
	return nil
}

func (s *Service) post(ctx context.Context, d storage.Delivery, url string, secrets []string) error {
	ts := s.Now()
	sig, err := client.SignWebhook(secrets, d.EventID, ts, d.Payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(d.Payload))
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
