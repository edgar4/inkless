// Package service implements signing requests, the ceremony state machine,
// events, webhooks and artifacts on any storage.Store.
package service

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/internal/tsa"
	"github.com/edgar4/inkless/storage"
)

const (
	LinkTTL       = 10 * time.Minute
	CeremonyTTL   = 30 * time.Minute
	CodeTTL       = 10 * time.Minute
	CodeAttempts  = 5
	CodeSends     = 3
	MaxSigners    = 10
	WebhookWindow = 72 * time.Hour
	AssuranceCode = "email_code"
)

type Config struct {
	BaseURL   string
	Secret    []byte
	Keys      *signer.Keys
	TSAURL    string
	Mailer    mail.Mailer
	PDFLimits pdf.Limits
	HTTP      *http.Client
	Logger    *slog.Logger
}

type Service struct {
	db         storage.Store
	cfg        Config
	tsa        *tsa.Client
	log        *slog.Logger
	finalizing sync.Map
	// Now is the clock.
	Now func() time.Time
}

func New(db storage.Store, cfg Config) *Service {
	if cfg.PDFLimits.MaxBytes == 0 {
		cfg.PDFLimits = pdf.DefaultLimits
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 15 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{db: db, cfg: cfg, tsa: &tsa.Client{URL: cfg.TSAURL, HTTP: cfg.HTTP}, log: cfg.Logger, Now: time.Now}
}

func (s *Service) now() time.Time { return s.Now().UTC().Truncate(time.Microsecond) }

func (s *Service) Keys() *signer.Keys { return s.cfg.Keys }

// Error is an API error with a stable code.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(status int, code, format string, a ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, a...)}
}

var (
	errNotFound      = errf(404, "not_found", "not found")
	errRequestClosed = errf(409, "request_not_open", "the signing request is not open for signing")
	errExpired       = errf(409, "request_expired", "the signing request has expired")
)

// AsError maps any error to an API error, hiding internal details.
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, storage.ErrNotFound) {
		return errNotFound
	}
	return errf(500, "internal", "internal error")
}

var idEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func newID(prefix string) string { return prefix + "_" + idEnc.EncodeToString(randBytes(15)) }

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func token() string { return base64.RawURLEncoding.EncodeToString(randBytes(32)) }

func sha(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func (s *Service) hmac(parts ...string) []byte {
	m := hmac.New(sha256.New, s.cfg.Secret)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return m.Sum(nil)
}

const txAttempts = 10

// tx runs fn in a transaction, retrying the whole of it when a concurrent
// change wins. fn must reset any state it sets outside the transaction.
func (s *Service) tx(ctx context.Context, fn func(storage.Tx) error) error {
	for attempt := 1; ; attempt++ {
		err := s.db.Tx(ctx, fn)
		if !errors.Is(err, storage.ErrConflict) {
			return err
		}
		if attempt == txAttempts {
			return errf(409, "conflict", "a concurrent change won; retry")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * time.Duration(1+mrand.IntN(5)) * time.Millisecond):
		}
	}
}

var _ pack.Timestamper = (*tsa.Client)(nil)
