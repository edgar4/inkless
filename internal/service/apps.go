package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/storage"
)

var brandColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// ApplicationSettings are the editable settings of an application.
type ApplicationSettings struct {
	Name           string
	BrandColor     string
	Theme          Theme
	WebhookURL     string
	AllowedOrigins []string
}

// Credentials are the secrets of an application. They are returned once and
// stored only as hashes (API key) or for signing (webhook secret).
type Credentials struct {
	ApplicationID string `json:"application_id"`
	APIKey        string `json:"api_key,omitempty"`
	WebhookSecret string `json:"webhook_secret,omitempty"`
}

func (a *ApplicationSettings) validate() error {
	if a.Name == "" || len(a.Name) > 200 {
		return errf(422, "invalid_request", "name must be 1-200 characters")
	}
	if a.BrandColor != "" && !brandColor.MatchString(a.BrandColor) {
		return errf(422, "invalid_request", "brand color must be #rrggbb")
	}
	if err := a.Theme.validate(); err != nil {
		return err
	}
	if a.WebhookURL != "" {
		if u, err := url.Parse(a.WebhookURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errf(422, "invalid_request", "webhook URL must be an absolute http(s) URL")
		}
	}
	for _, o := range a.AllowedOrigins {
		if u, err := url.Parse(o); err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" {
			return errf(422, "invalid_request", "origin %q must be scheme://host[:port]", o)
		}
	}
	return nil
}

func newAPIKey() string { return "ink_" + token() }

func newWebhookSecret() string { return "whsec_" + base64.StdEncoding.EncodeToString(randBytes(24)) }

// CreateApplication registers an API client and returns its secrets once.
func (s *Service) CreateApplication(ctx context.Context, a *ApplicationSettings) (*Credentials, error) {
	if err := a.validate(); err != nil {
		return nil, err
	}
	if err := checkContrast(ThemeColors(a.BrandColor, &a.Theme)); err != nil {
		return nil, err
	}
	theme, terr := encodeTheme(&a.Theme)
	if terr != nil {
		return nil, terr
	}
	c := &Credentials{ApplicationID: newID("app"), APIKey: newAPIKey(), WebhookSecret: newWebhookSecret()}
	now := s.now()
	err := s.tx(ctx, func(x storage.Tx) error {
		if err := x.InsertApplication(ctx, storage.Application{
			ID: c.ApplicationID, Name: a.Name, BrandColor: a.BrandColor, Theme: theme,
			WebhookURL: a.WebhookURL, AllowedOrigins: a.AllowedOrigins, CreatedAt: now,
		}); err != nil {
			return err
		}
		if err := x.InsertAPIKey(ctx, storage.APIKey{Hash: sha(c.APIKey), ApplicationID: c.ApplicationID, CreatedAt: now}); err != nil {
			return err
		}
		return x.InsertWebhookSecret(ctx, storage.WebhookSecret{ApplicationID: c.ApplicationID, Secret: c.WebhookSecret, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Applications lists all applications.
func (s *Service) Applications(ctx context.Context) ([]storage.Application, error) {
	var out []storage.Application
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		out, err = x.Applications(ctx)
		return err
	})
	return out, err
}

// UpdateApplication changes an application's settings; edit receives the
// current settings.
func (s *Service) UpdateApplication(ctx context.Context, id string, edit func(*ApplicationSettings)) error {
	return s.tx(ctx, func(x storage.Tx) error {
		a, err := x.Application(ctx, id)
		if err != nil {
			return err
		}
		theme, terr := decodeTheme(a.Theme)
		if terr != nil {
			return terr
		}
		set := ApplicationSettings{Name: a.Name, BrandColor: a.BrandColor, Theme: theme, WebhookURL: a.WebhookURL, AllowedOrigins: a.AllowedOrigins}
		edit(&set)
		if err := set.validate(); err != nil {
			return err
		}
		if colors := ThemeColors(set.BrandColor, &set.Theme); colors != ThemeColors(a.BrandColor, &theme) {
			if err := checkContrast(colors); err != nil {
				return err
			}
		}
		if a.Theme, terr = encodeTheme(&set.Theme); terr != nil {
			return terr
		}
		a.Name, a.BrandColor, a.WebhookURL, a.AllowedOrigins = set.Name, set.BrandColor, set.WebhookURL, set.AllowedOrigins
		return x.UpdateApplication(ctx, *a)
	})
}

// RotateAPIKey revokes the application's API keys and returns a new one.
func (s *Service) RotateAPIKey(ctx context.Context, id string) (*Credentials, error) {
	c := &Credentials{ApplicationID: id, APIKey: newAPIKey()}
	now := s.now()
	err := s.tx(ctx, func(x storage.Tx) error {
		if _, err := x.Application(ctx, id); err != nil {
			return err
		}
		if err := x.RevokeAPIKeys(ctx, id, now); err != nil {
			return err
		}
		return x.InsertAPIKey(ctx, storage.APIKey{Hash: sha(c.APIKey), ApplicationID: id, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// RotateWebhookSecret adds a new webhook secret. Current secrets keep
// signing deliveries for overlap, so receivers can switch without gaps.
func (s *Service) RotateWebhookSecret(ctx context.Context, id string, overlap time.Duration) (*Credentials, error) {
	c := &Credentials{ApplicationID: id, WebhookSecret: newWebhookSecret()}
	now := s.now()
	err := s.tx(ctx, func(x storage.Tx) error {
		if _, err := x.Application(ctx, id); err != nil {
			return err
		}
		if err := x.ExpireWebhookSecrets(ctx, id, now.Add(overlap)); err != nil {
			return err
		}
		return x.InsertWebhookSecret(ctx, storage.WebhookSecret{ApplicationID: id, Secret: c.WebhookSecret, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Authenticate resolves a bearer API key to its application.
func (s *Service) Authenticate(ctx context.Context, apiKey string) (string, error) {
	var app string
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		app, err = x.APIKeyApplication(ctx, sha(apiKey))
		return err
	})
	if errors.Is(err, storage.ErrNotFound) {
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
	var out *Stored
	err := s.tx(ctx, func(x storage.Tx) error {
		out = nil
		ok, err := x.InsertIdempotency(ctx, storage.Idempotency{ApplicationID: app, Key: key, RequestHash: reqHash, CreatedAt: s.now()})
		if err != nil || ok {
			return err
		}
		k, err := x.Idempotency(ctx, app, key)
		if errors.Is(err, storage.ErrNotFound) {
			return storage.ErrConflict
		}
		if err != nil {
			return err
		}
		switch {
		case !bytes.Equal(k.RequestHash, reqHash):
			return errf(422, "idempotency_key_reused", "this Idempotency-Key was used for a different request")
		case k.Status == 0:
			now := s.now()
			reclaimed, rerr := x.ReclaimIdempotency(ctx, app, key, now.Add(-idempotencyStale), now)
			if rerr != nil || reclaimed {
				return rerr
			}
			return errf(409, "idempotency_in_progress", "a request with this Idempotency-Key is still in progress")
		}
		out = &Stored{Status: k.Status, Body: k.Response}
		return nil
	})
	return out, err
}

const (
	idempotencyEndTimeout = 10 * time.Second
	// idempotencyStale is how long a key may stay in progress before a retry
	// takes it over, which frees keys left by a crashed instance.
	idempotencyStale = 5 * time.Minute
)

// IdempotencyEnd records the response, or releases the key after a server
// error or a 409 conflict so the client can retry. It completes even if the
// client has already gone away, so a key is never left in progress.
func (s *Service) IdempotencyEnd(ctx context.Context, app, key string, status int, body []byte) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), idempotencyEndTimeout)
	defer cancel()
	return s.tx(ctx, func(x storage.Tx) error {
		if status >= 500 || status == 409 {
			return x.DeleteIdempotency(ctx, app, key)
		}
		return x.CompleteIdempotency(ctx, app, key, status, body)
	})
}

// FailedDeliveries lists webhook deliveries that exhausted their retries.
func (s *Service) FailedDeliveries(ctx context.Context, app string) ([]client.WebhookDelivery, error) {
	out := []client.WebhookDelivery{}
	err := s.tx(ctx, func(x storage.Tx) error {
		ds, err := x.FailedDeliveries(ctx, app, 100)
		out = out[:0]
		for i := range ds {
			d := &ds[i]
			out = append(out, client.WebhookDelivery{
				EventID: d.EventID, Type: d.Type, RequestID: d.RequestID, Attempts: d.Attempts,
				LastError: d.LastError, CreatedAt: d.CreatedAt, FailedAt: d.FailedAt,
			})
		}
		return err
	})
	return out, err
}

func (s *Service) pruneIdempotency(ctx context.Context) error {
	return s.tx(ctx, func(x storage.Tx) error { return x.PruneIdempotency(ctx, s.now().Add(-24*time.Hour)) })
}

// Setting returns a stored setting.
func (s *Service) Setting(ctx context.Context, name string) (string, error) {
	var v []byte
	err := s.tx(ctx, func(x storage.Tx) error {
		var err error
		v, err = x.Setting(ctx, name)
		return err
	})
	return string(v), err
}

// PutSetting stores a setting, replacing any existing value.
func (s *Service) PutSetting(ctx context.Context, name, value string) error {
	return s.tx(ctx, func(x storage.Tx) error { return x.PutSetting(ctx, name, []byte(value)) })
}

// WebhookSecret returns the application's newest unexpired webhook secret.
func (s *Service) WebhookSecret(ctx context.Context, id string) (string, error) {
	var newest storage.WebhookSecret
	err := s.tx(ctx, func(x storage.Tx) error {
		all, err := x.WebhookSecrets(ctx, id, s.now())
		for _, w := range all {
			if w.CreatedAt.After(newest.CreatedAt) {
				newest = w
			}
		}
		return err
	})
	return newest.Secret, err
}
