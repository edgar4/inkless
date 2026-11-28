package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/edgar4/inkless/client"
)

var brandColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

type NewApplication struct {
	Name           string
	BrandColor     string
	WebhookURL     string
	AllowedOrigins []string
}

type Credentials struct {
	ApplicationID string
	APIKey        string
	WebhookSecret string
}

// CreateApplication registers an API client and returns its secrets once.
func (s *Service) CreateApplication(ctx context.Context, a NewApplication) (*Credentials, error) {
	if a.Name == "" {
		return nil, errf(422, "invalid_request", "name is required")
	}
	if a.BrandColor != "" && !brandColor.MatchString(a.BrandColor) {
		return nil, errf(422, "invalid_request", "brand color must be #rrggbb")
	}
	for _, o := range a.AllowedOrigins {
		if u, err := url.Parse(o); err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" {
			return nil, errf(422, "invalid_request", "origin %q must be scheme://host[:port]", o)
		}
	}
	c := &Credentials{
		ApplicationID: newID("app"),
		APIKey:        "ink_" + token(),
		WebhookSecret: "whsec_" + base64.StdEncoding.EncodeToString(randBytes(24)),
	}
	err := s.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO applications (id, name, brand_color, webhook_url, allowed_origins) VALUES ($1,$2,$3,$4,$5)`,
			c.ApplicationID, a.Name, a.BrandColor, a.WebhookURL, a.AllowedOrigins); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO api_keys (hash, application_id) VALUES ($1,$2)`, sha(c.APIKey), c.ApplicationID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO webhook_secrets (application_id, secret) VALUES ($1,$2)`, c.ApplicationID, c.WebhookSecret)
		return err
	})
	return c, err
}

// Authenticate resolves a bearer API key to its application.
func (s *Service) Authenticate(ctx context.Context, apiKey string) (string, error) {
	var app string
	err := s.db.QueryRow(ctx, `SELECT application_id FROM api_keys WHERE hash = $1 AND revoked_at IS NULL`, sha(apiKey)).Scan(&app)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errf(401, "unauthorized", "invalid API key")
	}
	return app, err
}

// Stored is a recorded response for an idempotency key.
type Stored struct {
	Status int
	Body   []byte
}

// IdempotencyBegin claims key for this request. It returns the stored
// response when the same request already completed.
func (s *Service) IdempotencyBegin(ctx context.Context, app, key string, reqHash []byte) (*Stored, error) {
	if key == "" || len(key) > 255 {
		return nil, errf(400, "idempotency_key_required", "an Idempotency-Key header (1-255 characters) is required on POST")
	}
	tag, err := s.db.Exec(ctx, `INSERT INTO idempotency_keys (application_id, key, request_hash) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, app, key, reqHash)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 1 {
		return nil, nil
	}
	var h, body []byte
	var status int
	if err := s.db.QueryRow(ctx, `SELECT request_hash, status, response FROM idempotency_keys WHERE application_id=$1 AND key=$2`, app, key).Scan(&h, &status, &body); err != nil {
		return nil, err
	}
	switch {
	case !bytes.Equal(h, reqHash):
		return nil, errf(422, "idempotency_key_reused", "this Idempotency-Key was used for a different request")
	case status == 0:
		return nil, errf(409, "idempotency_in_progress", "a request with this Idempotency-Key is still in progress")
	}
	return &Stored{Status: status, Body: body}, nil
}

// IdempotencyEnd records the response, or releases the key after a server
// error so the client can retry.
func (s *Service) IdempotencyEnd(ctx context.Context, app, key string, status int, body []byte) error {
	var err error
	if status >= 500 {
		_, err = s.db.Exec(ctx, `DELETE FROM idempotency_keys WHERE application_id=$1 AND key=$2`, app, key)
	} else {
		_, err = s.db.Exec(ctx, `UPDATE idempotency_keys SET status=$3, response=$4 WHERE application_id=$1 AND key=$2`, app, key, status, body)
	}
	return err
}

// FailedDeliveries lists webhook deliveries that exhausted their retries.
func (s *Service) FailedDeliveries(ctx context.Context, app string) ([]client.WebhookDelivery, error) {
	rows, err := s.db.Query(ctx, `SELECT event_id, type, request_id, attempts, last_error, created_at, failed_at
		FROM webhook_deliveries WHERE application_id=$1 AND failed_at IS NOT NULL ORDER BY failed_at DESC LIMIT 100`, app)
	if err != nil {
		return nil, err
	}
	out := []client.WebhookDelivery{}
	for rows.Next() {
		var d client.WebhookDelivery
		if err := rows.Scan(&d.EventID, &d.Type, &d.RequestID, &d.Attempts, &d.LastError, &d.CreatedAt, &d.FailedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Service) pruneIdempotency(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM idempotency_keys WHERE created_at < $1`, s.now().Add(-24*time.Hour))
	return err
}
