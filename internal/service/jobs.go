package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/storage"
)

// Run executes the background jobs every interval until ctx ends. Expiry,
// sealing and webhook delivery run independently, so a slow job does not
// delay the others. A request that just completed is sealed at once, apart
// from the job that retries failed seals.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case id := <-s.wake:
				if err := s.Finalize(ctx, id); err != nil && ctx.Err() == nil {
					s.log.Error("finalize failed; the worker will retry", "request_id", id, "err", err)
				}
			}
		}
	})
	for _, job := range s.jobs() {
		wg.Go(func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				s.runJob(ctx, job.name, job.run)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
	}
	wg.Wait()
}

type job struct {
	name string
	run  func(context.Context) error
}

func (s *Service) jobs() []job {
	return []job{
		{"expire", func(ctx context.Context) error {
			return errors.Join(s.ExpireDue(ctx), s.pruneIdempotency(ctx))
		}},
		{"finalize", s.finalizePending},
		{"webhooks", s.DeliverWebhooks},
		{"invites", s.SendInvites},
	}
}

func (s *Service) runJob(ctx context.Context, name string, run func(context.Context) error) {
	if err := run(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("job failed", "job", name, "err", err)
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

// ExpireDue moves open requests past expires_at to expired. A request that
// fails is logged and retried later with a growing delay; the others are
// still processed.
func (s *Service) ExpireDue(ctx context.Context) error {
	ids, err := s.ids(ctx, func(x storage.Tx) ([]string, error) { return x.OverdueRequests(ctx, s.now(), 100) })
	if err != nil {
		return err
	}
	for _, id := range ids {
		key := "expire/" + id
		if s.backoff.wait(key, s.now()) {
			continue
		}
		err := s.withRequest(ctx, "", id, func(t *rtx) error {
			if !t.open() || t.now.Before(t.r.ExpiresAt) {
				return nil
			}
			return t.end(client.StateExpired, client.EventRequestExpired, nil)
		})
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("expire requests: %w", ctx.Err())
			}
			s.backoff.fail(key, s.now())
			s.log.Error("expire failed", "request_id", id, "err", err)
			continue
		}
		s.backoff.ok(key)
	}
	return nil
}

func (s *Service) finalizePending(ctx context.Context) error {
	ids, err := s.ids(ctx, func(x storage.Tx) ([]string, error) { return x.UnsealedRequests(ctx, s.now(), 50) })
	if err != nil {
		return err
	}
	sealed := 0
	for _, id := range ids {
		key := "finalize/" + id
		if sealed == finalizeBatch {
			break
		}
		if s.backoff.wait(key, s.now()) {
			continue
		}
		sealed++
		if err := s.Finalize(ctx, id); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("finalize requests: %w", ctx.Err())
			}
			s.backoff.fail(key, s.now())
			s.log.Error("finalize failed", "request_id", id, "err", err)
			continue
		}
		s.backoff.ok(key)
	}
	return nil
}

const (
	webhookLease     = 2 * time.Minute
	webhookWorkers   = 8
	finalizeBatch    = 10
	webhookBodyLimit = 64 << 10
)

// DeliverWebhooks sends due deliveries, up to eight at a time, until none
// are due. Deliveries of one request go out in sequence order because only
// the first pending delivery of a request is due. request.completed waits until the
// artifacts exist. Each delivery is claimed with a lease before sending, so
// instances never send it twice at once.
func (s *Service) DeliverWebhooks(ctx context.Context) error {
	var errs []error
	for range 50 {
		n, err := s.deliverBatch(ctx)
		errs = append(errs, err)
		if n == 0 || err != nil || ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// deliverBatch sends up to 20 due deliveries. Each is leased or rescheduled
// as it is sent, so the next batch holds the events that were waiting behind
// them. DeliverWebhooks stops at the first batch with an error, so a failure
// that leaves deliveries due is not retried at once.
func (s *Service) deliverBatch(ctx context.Context) (int, error) {
	var due []storage.Delivery
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		due, err = x.DueDeliveries(ctx, s.now(), 20)
		return err
	})
	if err != nil {
		return 0, err
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
		sem  = make(chan struct{}, webhookWorkers)
	)
	for i := range due {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := s.deliver(ctx, &due[i]); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return len(due), errors.Join(errs...)
}

func (s *Service) deliver(ctx context.Context, d *storage.Delivery) error {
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
		for i := range ws {
			secrets = append(secrets, ws[i].Secret)
		}
		c := *d
		c.NextAttemptAt = lease
		return x.UpdateDelivery(ctx, &c, d.NextAttemptAt)
	})
	if errors.Is(err, storage.ErrConflict) {
		return nil
	}
	if err != nil {
		return err
	}
	sendErr := s.post(ctx, d, url, secrets)
	now := s.now()
	rec := *d
	rec.Attempts++
	switch {
	case sendErr == nil:
		rec.DeliveredAt, rec.LastError = &now, ""
	case now.Sub(d.CreatedAt) >= WebhookWindow:
		rec.FailedAt, rec.LastError = &now, sendErr.Error()
	default:
		rec.NextAttemptAt, rec.LastError = now.Add(min(10*time.Second<<min(d.Attempts, 20), 6*time.Hour)), sendErr.Error()
	}
	if sendErr != nil {
		s.log.WarnContext(ctx, "webhook delivery failed", "event_id", d.EventID, "application_id", d.ApplicationID, "attempt", rec.Attempts, "error", sendErr.Error())
	}
	err = s.db.Tx(ctx, func(x storage.Tx) error { return x.UpdateDelivery(ctx, &rec, lease) })
	if err != nil && !errors.Is(err, storage.ErrConflict) {
		return err
	}
	return nil
}

// post sends d. Its error is a short classification (status code or error
// class) that is safe to store and log: it carries no URL or credentials.
func (s *Service) post(ctx context.Context, d *storage.Delivery, url string, secrets []string) error {
	ts := s.Now()
	sig, err := client.SignWebhook(secrets, d.EventID, ts, d.Payload)
	if err != nil {
		return errors.New("signing failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(d.Payload))
	if err != nil {
		return errors.New("invalid webhook url")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Inkless-Webhooks/1")
	req.Header.Set("webhook-id", d.EventID)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts.Unix(), 10))
	req.Header.Set("webhook-signature", sig)
	resp, err := s.webhooks.Do(req)
	if err != nil {
		return errors.New(transportClass(err))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookBodyLimit))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return nil
}

func transportClass(err error) string {
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns lookup failed"
	case strings.Contains(err.Error(), "webhook address is not allowed"):
		return "address not allowed"
	default:
		return "connection failed"
	}
}
