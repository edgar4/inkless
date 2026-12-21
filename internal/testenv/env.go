package testenv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edgar4/inkless/blob"
	_ "github.com/edgar4/inkless/blob/disk" // registers the file driver
	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/server"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/storage"
	"github.com/edgar4/inkless/verify"
)

// Env is a running in-process Inkless.
type Env struct {
	// URL is the server's base URL.
	URL string
	// Service is the running service, for direct calls and ticking jobs.
	Service *service.Service
	// Mailer captures the codes the service emails.
	Mailer *Mailer
	// Keys are the signing and trust keys the service uses.
	Keys *signer.Keys
	// Store is the open database.
	Store storage.Store
	// Clock is the service's clock. Advance it to move time forward
	// without waiting.
	Clock *Clock
	// TSAURL is the local timestamp authority the service uses.
	TSAURL string

	srv, tsa *httptest.Server
	cancel   func()
	done     chan struct{}
	blobDir  string
}

// Start runs Inkless against dbURL with fresh development keys. Background
// jobs run every 50ms.
func Start(ctx context.Context, dbURL string) (*Env, error) {
	pki, err := devpki.New(time.Now())
	if err != nil {
		return nil, fmt.Errorf("testenv: dev pki: %w", err)
	}
	keys, err := signer.DevKeys(pki, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("testenv: dev keys: %w", err)
	}
	return StartWith(ctx, dbURL, keys, pki.TSA)
}

// StartWith runs Inkless against dbURL with keys and a local TSA issuing
// tokens with tsa.
func StartWith(ctx context.Context, dbURL string, keys *signer.Keys, tsa devpki.Cert) (*Env, error) {
	st, err := storage.Open(ctx, dbURL)
	if err != nil {
		return nil, fmt.Errorf("testenv: open store: %w", err)
	}
	blobDir, err := os.MkdirTemp("", "inkless-blobs-")
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("testenv: create blob dir: %w", err)
	}
	blobs, err := blob.Open(ctx, "file:"+blobDir)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("testenv: open blob store: %w", err)
	}
	e := &Env{Mailer: &Mailer{}, Keys: keys, Store: st, Clock: &Clock{}, done: make(chan struct{}), blobDir: blobDir}
	e.tsa = httptest.NewServer(devpki.TSAHandler(tsa, time.Now))
	e.TSAURL = e.tsa.URL
	e.srv = httptest.NewUnstartedServer(nil)
	e.URL = "http://" + e.srv.Listener.Addr().String()
	e.Service = service.New(st, service.Config{
		BaseURL: e.URL, Blobs: blobs, Secret: []byte(randHex()), Keys: keys, TSAURL: e.tsa.URL, Mailer: e.Mailer,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Development: true,
	})
	e.Service.Now = e.Clock.Now
	e.srv.Config.Handler = server.Handler(e.Service, server.Options{})
	e.srv.Start()
	jobs, cancel := context.WithCancel(context.WithoutCancel(ctx))
	e.cancel = cancel
	go func() { e.Service.Run(jobs, 50*time.Millisecond); close(e.done) }()
	return e, nil
}

// Complete runs one single-signer request to completion and returns its
// sealed PDF and evidence package.
func (e *Env) Complete(ctx context.Context) (final, pkg []byte, err error) {
	creds, err := e.Service.CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic App", AllowedOrigins: []string{"https://app.example.test"}})
	if err != nil {
		return nil, nil, fmt.Errorf("create application: %w", err)
	}
	c := &client.Client{BaseURL: e.URL, APIKey: creds.APIKey}
	doc, err := c.UploadDocument(ctx, fixture.SyntheticPDF("Synthetic agreement", randHex()), client.IdempotencyKey())
	if err != nil {
		return nil, nil, err
	}
	addr := "signer-" + randHex() + "@example.test"
	r, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
		DocumentID: doc.ID, Routing: "parallel", ExpiresAt: time.Now().Add(time.Hour),
		Signers: []client.SignerInput{{Ref: "s1", Name: "Synthetic Signer", Email: addr, Order: 1}},
	}, client.IdempotencyKey())
	if err != nil {
		return nil, nil, err
	}
	if _, err = c.Issue(ctx, r.ID, client.IdempotencyKey()); err != nil {
		return nil, nil, err
	}
	sess, err := c.CreateSession(ctx, r.ID, "s1", client.CreateSession{
		Assertion: client.Assertion{Subject: "user-1", Email: addr, Method: "password", AuthenticatedAt: time.Now()}, ReturnURL: "https://app.example.test/done",
	}, client.IdempotencyKey())
	if err != nil {
		return nil, nil, err
	}
	b := NewBrowser(e.URL)
	resp, err := b.Ready(sess.URL, e.Mailer, addr)
	if err != nil {
		return nil, nil, fmt.Errorf("open review page: %w", err)
	}
	if resp.Status != http.StatusOK {
		return nil, nil, fmt.Errorf("review page: status %d", resp.Status)
	}
	if _, err = b.Sign(); err != nil {
		return nil, nil, fmt.Errorf("sign: %w", err)
	}
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	for {
		if pkg, err = c.Artifact(ctx, r.ID, "evidence.zip"); err == nil {
			final, err = c.Artifact(ctx, r.ID, "final.pdf")
			return final, pkg, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, fmt.Errorf("request %s: %w", r.ID, ctx.Err())
		case <-deadline.C:
			return nil, nil, fmt.Errorf("request %s did not complete: %w", r.ID, err)
		case <-poll.C:
		}
	}
}

// Close stops the server and background jobs and closes the store.
func (e *Env) Close() {
	e.cancel()
	<-e.done
	e.srv.Close()
	e.tsa.Close()
	_ = e.Store.Close()
	_ = os.RemoveAll(e.blobDir)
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

// Clock is real time plus an offset that tests advance.
type Clock struct{ offset atomic.Int64 }

// Now returns the current time moved forward by the total Advance.
func (c *Clock) Now() time.Time { return time.Now().Add(time.Duration(c.offset.Load())) }

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) { c.offset.Add(int64(d)) }

// Mailer captures messages instead of sending them, unless UseMailpit was
// called.
type Mailer struct {
	mu      sync.Mutex
	msgs    []mail.Message
	relay   mail.Mailer
	mailpit string
}

// UseMailpit makes the mailer deliver through relay and read codes back from
// the Mailpit API at api.
func (m *Mailer) UseMailpit(relay mail.Mailer, api string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relay, m.mailpit = relay, api
}

// Send records msg, or delivers it through the Mailpit relay.
func (m *Mailer) Send(ctx context.Context, msg mail.Message) error {
	m.mu.Lock()
	relay := m.relay
	if relay == nil {
		m.msgs = append(m.msgs, msg)
	}
	m.mu.Unlock()
	if relay != nil {
		return relay.Send(ctx, msg) //nolint:wrapcheck // test double passes the relay's error through
	}
	return nil
}

var (
	codeRE = regexp.MustCompile(`\b(\d{6})\b`)
	linkRE = regexp.MustCompile(`https?://\S+/i/\S+`)
)

// LastCode returns the most recent code mailed to addr, or "" if there is
// none.
func (m *Mailer) LastCode(addr string) string { return m.last(addr, codeRE) }

// LastInvite returns the most recent invitation link mailed to addr, or ""
// if there is none.
func (m *Mailer) LastInvite(addr string) string { return m.last(addr, linkRE) }

func (m *Mailer) last(addr string, re *regexp.Regexp) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mailpit != "" {
		return mailpitFind(m.mailpit, addr, re)
	}
	for i := len(m.msgs) - 1; i >= 0; i-- {
		if m.msgs[i].To == addr {
			if v := re.FindString(m.msgs[i].Text); v != "" {
				return v
			}
		}
	}
	return ""
}

func mailpitFind(api, addr string, re *regexp.Regexp) string {
	var list struct{ Messages []struct{ ID string } }
	if getJSON(api+"/api/v1/search?limit=1&query="+url.QueryEscape(`to:"`+addr+`"`), &list) != nil || len(list.Messages) == 0 {
		return ""
	}
	var msg struct{ Text string }
	if getJSON(api+"/api/v1/message/"+url.PathEscape(list.Messages[0].ID), &msg) != nil {
		return ""
	}
	return re.FindString(msg.Text)
}

func getJSON(u string, v any) error {
	resp, err := http.Get(u) //nolint:gosec,noctx // test helper; u is the configured Mailpit API
	if err != nil {
		return err //nolint:wrapcheck // callers only test for failure
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mailpit: http %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v) //nolint:wrapcheck // callers only test for failure
}

// Browser drives the hosted ceremony like a user agent with cookies. It
// does not follow redirects, so outcomes can be inspected.
type Browser struct {
	// Base is the server's base URL.
	Base string
	c    *http.Client
	page string
}

// NewBrowser returns a Browser with an empty cookie jar for the server at base.
func NewBrowser(base string) *Browser {
	jar, _ := cookiejar.New(nil)
	return &Browser{Base: base, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Response is a page or redirect.
type Response struct {
	// Status is the HTTP status code.
	Status int
	// Location is the Location header, set on redirects.
	Location string
	// Body is the response body.
	Body string
}

func (b *Browser) do(req *http.Request) (*Response, error) {
	resp, err := b.c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	r := &Response{Status: resp.StatusCode, Location: resp.Header.Get("Location"), Body: string(body)}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		b.page = r.Body
	}
	return r, nil
}

// Get loads a URL (absolute, or a path on Base).
func (b *Browser) Get(u string) (*Response, error) {
	if strings.HasPrefix(u, "/") {
		u = b.Base + u
	}
	req, err := http.NewRequest(http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	return b.do(req)
}

// Embed loads a path on Base the way a browser loads an iframe.
func (b *Browser) Embed(path string) (*Response, error) {
	req, err := http.NewRequest(http.MethodGet, b.Base+path, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Sec-Fetch-Dest", "iframe")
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
		return nil, fmt.Errorf("build request: %w", err)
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
		func() (*Response, error) { return b.Open(link) },
		func() (*Response, error) { return b.Get("/c") },
		func() (*Response, error) { return b.Post("/c/code", nil) },
		func() (*Response, error) { return b.Get("/c") },
		func() (*Response, error) { return b.Post("/c/verify", url.Values{"code": {m.LastCode(email)}}) },
		func() (*Response, error) { return b.Get("/c") },
		b.view,
	}
	var r *Response
	for _, s := range steps {
		next, err := s()
		if err != nil {
			return nil, err
		}
		if next.Status >= 400 {
			return next, nil
		}
		if next.Body != "" || r == nil {
			r = next
		}
	}
	return r, nil
}

// Open loads a signing link like a user who presses its start button: the
// link page asks first, and only the form post consumes the link. It
// returns the response that carries the session cookie, or the link page
// itself when the link cannot be opened.
func (b *Browser) Open(link string) (*Response, error) {
	resp, err := b.Get(link)
	if err != nil || resp.Status != http.StatusOK {
		return resp, err
	}
	return b.Post(strings.TrimPrefix(link, b.Base), nil)
}

// view fetches the PDF the review page embeds, which is what lets the
// signer sign.
func (b *Browser) view() (*Response, error) {
	resp, err := b.Get("/c/document.pdf")
	if err != nil {
		return nil, err
	}
	resp.Body = ""
	return resp, nil
}

var continueRE = regexp.MustCompile(`class="continue" href="([^"]+)"`)

// Sign ticks consent and signs on the current review page. The signed page
// links back to the application; on success the returned Location is that
// link, as if the signer had followed it.
func (b *Browser) Sign() (*Response, error) {
	form := url.Values{"consent": {"yes"}}
	if strings.Contains(b.page, "data-required") {
		form.Set("drawing", "[[[20,120],[110,20],[80,176],[150,70],[194,120],[276,65],[319,136],[420,100],[618,130]]]")
	}
	return b.finish(b.Post("/c/sign", form))
}

// Decline declines on the current review page with the given reason. Like
// Sign, it resolves Location to the link back to the application.
func (b *Browser) Decline(reason string) (*Response, error) {
	return b.finish(b.Post("/c/decline", url.Values{"reason": {reason}}))
}

func (b *Browser) finish(resp *Response, err error) (*Response, error) {
	if err != nil || resp.Status != http.StatusSeeOther {
		return resp, err
	}
	saved := b.page
	defer func() { b.page = saved }()
	page, err := b.Get(resp.Location)
	if err != nil {
		return nil, err
	}
	if m := continueRE.FindStringSubmatch(page.Body); m != nil {
		resp.Location = html.UnescapeString(m[1])
	}
	return resp, nil
}
