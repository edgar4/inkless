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
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/internal/tsa"
	"github.com/edgar4/inkless/storage"
)

const (
	// LinkTTL is how long a signing link can be opened after it is created.
	LinkTTL = 10 * time.Minute
	// CeremonyTTL is how long an opened ceremony session stays valid.
	CeremonyTTL = 30 * time.Minute
	// CodeTTL is how long an emailed code can be entered.
	CodeTTL = 10 * time.Minute
	// CodeAttempts is the number of guesses allowed per code.
	CodeAttempts = 5
	// CodeSends is the number of codes that can be sent per session.
	CodeSends = 3
	// DefaultExpiry is how long a request stays open when it sets no
	// expires_at.
	DefaultExpiry = 30 * 24 * time.Hour
	// MaxSigners is the largest number of signers on one request.
	MaxSigners = 10
	// WebhookWindow is how long a webhook delivery is retried before it
	// is marked failed.
	WebhookWindow = 72 * time.Hour
	// AssuranceCode is the assurance level that verifies the signer's email
	// address with a one-time code.
	AssuranceCode = "email_code"
)

// Config holds the service's dependencies and settings.
type Config struct {
	// BaseURL is the public origin used in signing links.
	BaseURL string
	// Secret keys the HMAC that protects emailed codes.
	Secret []byte
	// Keys are the seal and evidence signing keys.
	Keys *signer.Keys
	// TSAURL is the RFC 3161 timestamp authority.
	TSAURL string
	// Blobs holds document and artifact bytes.
	Blobs blob.Store
	// Mailer sends signing codes.
	Mailer mail.Mailer
	// PDFLimits bounds uploaded documents; zero uses pdf.DefaultLimits.
	PDFLimits pdf.Limits
	// HTTP is the client for timestamp requests; zero uses a client with a
	// 15 second timeout.
	HTTP *http.Client
	// Logger receives service logs; zero uses slog.Default.
	Logger *slog.Logger
	// Development lets webhooks reach loopback and link-local addresses.
	// Production refuses them at dial time.
	Development bool
	// WebhookPrivate lets production webhooks reach private and shared
	// (CGNAT) addresses.
	WebhookPrivate bool
}

// Service implements the signing workflow on a storage.Store.
type Service struct {
	db         storage.Store
	cfg        Config
	tsa        *tsa.Client
	log        *slog.Logger
	finalizing sync.Map
	// wake holds requests that just completed, to seal ahead of the backlog.
	wake     chan string
	webhooks *http.Client
	backoff  backoff
	// Now is the clock.
	Now func() time.Time
}

// New returns a Service on db.
func New(db storage.Store, cfg Config) *Service { //nolint:gocritic // hugeParam: Config is passed once at startup and the signature is public
	if cfg.PDFLimits.MaxBytes == 0 {
		cfg.PDFLimits = pdf.DefaultLimits
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 15 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{
		db: db, cfg: cfg, tsa: &tsa.Client{URL: cfg.TSAURL, HTTP: cfg.HTTP}, log: cfg.Logger, wake: make(chan string, 64),
		webhooks: webhookClient(cfg.HTTP, cfg.Development, cfg.WebhookPrivate), Now: time.Now,
	}
}

func (s *Service) now() time.Time { return s.Now().UTC().Truncate(time.Microsecond) }

// Keys returns the configured signing keys.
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

type requestIDKey struct{}

// WithRequestID returns ctx carrying a request id for log correlation.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestID returns the request id in ctx, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// Logger returns the service's logger.
func (s *Service) Logger() *slog.Logger { return s.log }

// Report maps err like AsError and logs it server-side, with the request id
// in ctx and the route, when it is not a deliberate service error.
func (s *Service) Report(ctx context.Context, route string, err error) *Error {
	e := AsError(err)
	if e.Status >= 500 {
		s.log.ErrorContext(ctx, "internal error", "request_id", RequestID(ctx), "route", route, "err", err)
	}
	return e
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
			return fmt.Errorf("retry transaction: %w", ctx.Err())
		case <-time.After(time.Duration(attempt) * time.Duration(1+mrand.IntN(5)) * time.Millisecond): //nolint:gosec // retry jitter, not security-sensitive
		}
	}
}

var _ pack.Timestamper = (*tsa.Client)(nil)

const (
	backoffBase = 5 * time.Second
	backoffMax  = 10 * time.Minute
)

// backoff delays retries of background work on items that keep failing, so
// one broken item does not hog every tick. It is in memory: a restart
// retries immediately.
type backoff struct {
	mu sync.Mutex
	m  map[string]backoffEntry
}

type backoffEntry struct {
	failures int
	next     time.Time
}

func (b *backoff) wait(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return now.Before(b.m[key].next)
}

func (b *backoff) fail(key string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]backoffEntry{}
	}
	e := b.m[key]
	e.failures++
	e.next = now.Add(min(backoffBase<<min(e.failures-1, 10), backoffMax))
	b.m[key] = e
}

func (b *backoff) ok(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, key)
}

func webhookClient(base *http.Client, development, private bool) *http.Client {
	hc := *base
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if development {
		return &hc
	}
	t, ok := base.Transport.(*http.Transport)
	if !ok {
		if base.Transport != nil {
			return &hc
		}
		t, _ = http.DefaultTransport.(*http.Transport)
	}
	t = t.Clone()
	t.Proxy = nil
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: refuseInternal(private)}).DialContext
	hc.Transport = t
	return &hc
}

var (
	awsMetadataV6 = netip.MustParseAddr("fd00:ec2::254")
	sharedSpace   = netip.MustParsePrefix("100.64.0.0/10")
)

func refuseInternal(private bool) func(_, address string, _ syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("webhook address: %w", err)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("webhook address: %w", err)
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.IsInterfaceLocalMulticast() || ip == awsMetadataV6 || (!private && (ip.IsPrivate() || sharedSpace.Contains(ip))) {
			return errors.New("webhook address is not allowed")
		}
		return nil
	}
}
