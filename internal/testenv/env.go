package testenv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/server"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/internal/store"
	"github.com/edgar4/inkless/verify"
)

type Env struct {
	URL     string
	Service *service.Service
	Mailer  *Mailer
	Keys    *signer.Keys
	DB      *pgxpool.Pool

	srv, tsa *httptest.Server
	cancel   func()
	done     chan struct{}
}

// Start runs Inkless against dbURL. Background jobs run every 50ms.
func Start(ctx context.Context, dbURL string) (*Env, error) {
	pool, err := store.Open(ctx, dbURL)
	if err != nil {
		return nil, err
	}
	if err := store.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	pki, err := devpki.New(time.Now())
	if err != nil {
		return nil, err
	}
	keys, err := signer.DevKeys(pki, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	e := &Env{Mailer: &Mailer{}, Keys: keys, DB: pool, done: make(chan struct{})}
	e.tsa = httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	e.srv = httptest.NewUnstartedServer(nil)
	e.URL = "http://" + e.srv.Listener.Addr().String()
	e.Service = service.New(pool, service.Config{
		BaseURL: e.URL, Secret: []byte(randHex()), Keys: keys, TSAURL: e.tsa.URL, Mailer: e.Mailer,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	e.srv.Config.Handler = server.Handler(e.Service, server.Options{})
	e.srv.Start()
	jobs, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go func() { e.Service.Run(jobs, 50*time.Millisecond); close(e.done) }()
	return e, nil
}

func (e *Env) Close() {
	e.cancel()
	<-e.done
	e.srv.Close()
	e.tsa.Close()
	e.DB.Close()
}

// VerifyOptions returns the trust configuration matching the env's keys.
func (e *Env) VerifyOptions() verify.Options {
	return verify.Options{KeyListRoot: e.Keys.RootThumbprint, SealRoots: e.Keys.SealRoots, TSARoots: e.Keys.TSARoots}
}

func randHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Mailer captures messages instead of sending them.
type Mailer struct {
	mu   sync.Mutex
	msgs []mail.Message
}

func (m *Mailer) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, msg)
	return nil
}

var codeRE = regexp.MustCompile(`\b(\d{6})\b`)

// LastCode returns the most recent code mailed to addr.
func (m *Mailer) LastCode(addr string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.msgs) - 1; i >= 0; i-- {
		if m.msgs[i].To == addr {
			return codeRE.FindString(m.msgs[i].Text)
		}
	}
	return ""
}

// Browser drives the hosted ceremony like a user agent with cookies. It
// does not follow redirects, so outcomes can be inspected.
type Browser struct {
	Base string
	c    *http.Client
	page string
}

func NewBrowser(base string) *Browser {
	jar, _ := cookiejar.New(nil)
	return &Browser{Base: base, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Response is a page or redirect.
type Response struct {
	Status   int
	Location string
	Body     string
}

func (b *Browser) do(req *http.Request) (*Response, error) {
	resp, err := b.c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	r := &Response{Status: resp.StatusCode, Location: resp.Header.Get("Location"), Body: string(body)}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		b.page = r.Body
	}
	return r, err
}

// Get loads a URL (absolute, or a path on Base).
func (b *Browser) Get(u string) (*Response, error) {
	if strings.HasPrefix(u, "/") {
		u = b.Base + u
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return b.do(req)
}

var (
	nonceRE  = regexp.MustCompile(`name="nonce" value="([^"]+)"`)
	digestRE = regexp.MustCompile(`name="document_sha256" value="([^"]+)"`)
)

// Post submits a form on the current page, adding its nonce and document
// digest unless fields sets them.
func (b *Browser) Post(path string, fields url.Values) (*Response, error) {
	if fields == nil {
		fields = url.Values{}
	}
	if m := nonceRE.FindStringSubmatch(b.page); m != nil && fields.Get("nonce") == "" {
		fields.Set("nonce", m[1])
	}
	if m := digestRE.FindStringSubmatch(b.page); m != nil && fields.Get("document_sha256") == "" {
		fields.Set("document_sha256", m[1])
	}
	req, err := http.NewRequest(http.MethodPost, b.Base+path, strings.NewReader(fields.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

// Page is the last HTML page loaded.
func (b *Browser) Page() string { return b.page }

// Ready opens a session link, requests a code, enters it and loads the
// review page. It returns the review page response.
func (b *Browser) Ready(link string, m *Mailer, email string) (*Response, error) {
	steps := []func() (*Response, error){
		func() (*Response, error) { return b.Get(link) },
		func() (*Response, error) { return b.Get("/c") },
		func() (*Response, error) { return b.Post("/c/code", nil) },
		func() (*Response, error) { return b.Get("/c") },
		func() (*Response, error) { return b.Post("/c/verify", url.Values{"code": {m.LastCode(email)}}) },
		func() (*Response, error) { return b.Get("/c") },
	}
	var r *Response
	var err error
	for _, s := range steps {
		if r, err = s(); err != nil {
			return nil, err
		}
		if r.Status >= 400 {
			return r, nil
		}
	}
	return r, nil
}

// Sign ticks consent and signs on the current review page.
func (b *Browser) Sign() (*Response, error) {
	return b.Post("/c/sign", url.Values{"consent": {"yes"}})
}
