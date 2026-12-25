package server_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/testenv"
	"github.com/edgar4/inkless/storage"
	"github.com/edgar4/inkless/verify"
)

const origin = "https://app.example.test"

var env *testenv.Env

// TestAcceptance runs every scenario against each configured storage driver.
func TestAcceptance(t *testing.T) {
	for _, driver := range testenv.Drivers() {
		t.Run(driver, func(t *testing.T) {
			ctx := context.Background()
			dbURL, drop, err := testenv.Database(ctx, driver)
			if err != nil {
				t.Fatal(err)
			}
			defer drop()
			if env, err = testenv.Start(ctx, dbURL); err != nil {
				t.Fatal(err)
			}
			defer env.Close()
			for _, tc := range []struct {
				name string
				fn   func(*testing.T)
			}{
				{"ReplayedSessionLink", testReplayedSessionLink},
				{"ReplayedCode", testReplayedCode},
				{"CodeLockout", testCodeLockout},
				{"CodeSendLimit", testCodeSendLimit},
				{"SignAfterRevoke", testSignAfterRevoke},
				{"SignAfterExpiry", testSignAfterExpiry},
				{"ConcurrentSigningSameSigner", testConcurrentSigningSameSigner},
				{"ConcurrentSigningParallelSigners", testConcurrentSigningParallelSigners},
				{"SubmitRetryIsIdempotent", testSubmitRetryIsIdempotent},
				{"SequentialTurn", testSequentialTurn},
				{"PrintedSignature", testPrintedSignature},
				{"PlacedSignatures", testPlacedSignatures},
				{"AppSession", testAppSession},
				{"EmailPolicy", testEmailPolicy},
				{"Decline", testDecline},
				{"ReturnURLMustBeAllowed", testReturnURLMustBeAllowed},
				{"IdempotencyKeys", testIdempotencyKeys},
				{"UploadRejects", testUploadRejects},
				{"UploadMerged", testUploadMerged},
				{"WebhookRetry", testWebhookRetry},
				{"SignRequiresDocumentView", testSignRequiresDocumentView},
				{"SignerLockout", testSignerLockout},
				{"SessionCap", testSessionCap},
				{"ResponseHeaders", testResponseHeaders},
				{"CeremonyPolicy", testCeremonyPolicy},
				{"Invitation", testInvitation},
				{"StartSigning", testStartSigning},
				{"Health", testHealth},
			} {
				t.Run(tc.name, tc.fn)
			}
		})
	}
}

var seq atomic.Int64

func newApp(t *testing.T, webhook string) (*client.Client, *service.Credentials) {
	t.Helper()
	creds, err := env.Service.CreateApplication(context.Background(), &service.ApplicationSettings{
		Name: "Synthetic App " + t.Name(), WebhookURL: webhook, AllowedOrigins: []string{origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &client.Client{BaseURL: env.URL, APIKey: creds.APIKey}, creds
}

func issued(t *testing.T, c *client.Client, routing string, signers int) *client.SigningRequest {
	t.Helper()
	return issuedFor(t, c, routing, signers, time.Hour)
}

func issuedFor(t *testing.T, c *client.Client, routing string, signers int, ttl time.Duration) *client.SigningRequest {
	t.Helper()
	ctx := context.Background()
	n := seq.Add(1)
	doc, err := c.UploadDocument(ctx, fixture.SyntheticPDF("Synthetic agreement", t.Name(), fmt.Sprint(n)), client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	in := client.CreateSigningRequest{DocumentID: doc.ID, Routing: routing, ExpiresAt: env.Clock.Now().Add(ttl)}
	for i := 1; i <= signers; i++ {
		in.Signers = append(in.Signers, client.SignerInput{
			Ref: fmt.Sprintf("s%d", i), Name: fmt.Sprintf("Signer %d", i), Email: fmt.Sprintf("s%d-%d@example.test", i, n), Order: i,
		})
	}
	r, err := c.CreateSigningRequest(ctx, in, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	if r, err = c.Issue(ctx, r.ID, client.IdempotencyKey()); err != nil {
		t.Fatal(err)
	}
	return r
}

func email(r *client.SigningRequest, ref string) string {
	for _, s := range r.Signers {
		if s.Ref == ref {
			return s.Email
		}
	}
	return ""
}

func session(c *client.Client, r *client.SigningRequest, ref, returnURL string) (string, error) {
	s, err := c.CreateSession(context.Background(), r.ID, ref, client.CreateSession{
		Assertion: client.Assertion{Subject: "user-" + ref, Email: email(r, ref), Method: "password", AuthenticatedAt: time.Now()},
		ReturnURL: returnURL,
	}, client.IdempotencyKey())
	if err != nil {
		return "", err
	}
	return s.URL, nil
}

func mustSession(t *testing.T, c *client.Client, r *client.SigningRequest, ref string) string {
	t.Helper()
	u, err := session(c, r, ref, origin+"/done")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func ready(t *testing.T, c *client.Client, r *client.SigningRequest, ref string) *testenv.Browser {
	t.Helper()
	b := testenv.NewBrowser(env.URL)
	resp, err := b.Ready(mustSession(t, c, r, ref), env.Mailer, email(r, ref))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || !strings.Contains(resp.Body, `action="/c/sign"`) {
		t.Fatalf("review page not reached: %d", resp.Status)
	}
	return b
}

func status(t *testing.T, r *testenv.Response, err error, want int) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != want {
		t.Fatalf("status %d, want %d", r.Status, want)
	}
}

func send(t *testing.T, req *http.Request) (code int, header http.Header, body []byte) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if body, err = io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, body
}

func execSQL(t *testing.T, query string) {
	t.Helper()
	if _, err := env.Store.(interface{ DB() *sql.DB }).DB().Exec(query); err != nil {
		t.Fatal(err)
	}
}

func await(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func apiStatus(t *testing.T, err error, want int, code string) {
	t.Helper()
	var e *client.Error
	if !errors.As(err, &e) || e.Status != want || (code != "" && e.Code != code) {
		t.Fatalf("got %v, want %d %s", err, want, code)
	}
}

func get(t *testing.T, c *client.Client, id string) *client.SigningRequest {
	t.Helper()
	r, err := c.GetSigningRequest(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func testReplayedSessionLink(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	link := mustSession(t, c, r, "s1")
	if !strings.HasPrefix(link, env.URL+"/s/") || strings.Contains(link, r.ID) || strings.Contains(link, "example.test") {
		t.Fatalf("link leaks data: %s", link)
	}
	preview := testenv.NewBrowser(env.URL)
	resp, err := preview.Get(link)
	status(t, resp, err, http.StatusOK)
	if strings.Contains(resp.Body, "inkless_ceremony") || !strings.Contains(resp.Body, `method="post"`) {
		t.Fatal("the link page must ask before consuming the link")
	}
	b := testenv.NewBrowser(env.URL)
	resp, err = b.Open(link)
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get(link)
	status(t, resp, err, http.StatusGone)
	resp, err = testenv.NewBrowser(env.URL).Get(link)
	status(t, resp, err, http.StatusGone)
}

func testReplayedCode(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	b1 := ready(t, c, r, "s1")
	code := env.Mailer.LastCode(email(r, "s1"))

	b2 := testenv.NewBrowser(env.URL)
	resp, err := b2.Open(mustSession(t, c, r, "s1"))
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b2.Get("/c")
	status(t, resp, err, 200)
	resp, err = b2.Post("/c/verify", url.Values{"code": {code}})
	status(t, resp, err, http.StatusConflict)
	resp, err = b2.Post("/c/code", nil)
	status(t, resp, err, http.StatusSeeOther)
	if fresh := env.Mailer.LastCode(email(r, "s1")); fresh == code {
		t.Skip("random code collision")
	}
	resp, err = b2.Get("/c")
	status(t, resp, err, 200)
	resp, err = b2.Post("/c/verify", url.Values{"code": {code}})
	status(t, resp, err, http.StatusUnprocessableEntity)

	resp, err = b1.Sign()
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b1.Post("/c/verify", url.Values{"code": {code}})
	status(t, resp, err, http.StatusConflict)
}

func testCodeLockout(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	b := testenv.NewBrowser(env.URL)
	resp, err := b.Open(mustSession(t, c, r, "s1"))
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get("/c")
	status(t, resp, err, 200)
	resp, err = b.Post("/c/code", nil)
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get("/c")
	status(t, resp, err, 200)
	code := env.Mailer.LastCode(email(r, "s1"))
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 0; i < service.CodeAttempts; i++ {
		resp, err = b.Post("/c/verify", url.Values{"code": {wrong}})
		status(t, resp, err, http.StatusUnprocessableEntity)
	}
	if !strings.Contains(resp.Body, "Send a new code") || strings.Contains(resp.Body, "latest email") {
		t.Fatal("the locked code should be replaced, not retried")
	}
	resp, err = b.Post("/c/verify", url.Values{"code": {code}})
	status(t, resp, err, http.StatusTooManyRequests)
	resp, err = b.Get("/c/document.pdf")
	status(t, resp, err, http.StatusConflict)
}

func testCodeSendLimit(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	for _, sends := range []int{3, 3, 3, 1, 0} {
		b := testenv.NewBrowser(env.URL)
		resp, err := b.Open(mustSession(t, c, r, "s1"))
		status(t, resp, err, http.StatusSeeOther)
		resp, err = b.Get("/c")
		status(t, resp, err, http.StatusOK)
		if sends == 0 {
			if strings.Contains(resp.Body, `action="/c/code"`) || !strings.Contains(resp.Body, "contact the sender") {
				t.Fatal("no codes left across sessions, expected help instead of a send button")
			}
			return
		}
		for range sends {
			resp, err = b.Post("/c/code", nil)
			status(t, resp, err, http.StatusSeeOther)
			resp, err = b.Get("/c")
			status(t, resp, err, http.StatusOK)
		}
		if strings.Contains(resp.Body, `action="/c/code"`) || !strings.Contains(resp.Body, `action="/c/verify"`) {
			t.Fatal("the last code should still work without offering another send")
		}
	}
}

func testSignAfterRevoke(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	b := ready(t, c, r, "s1")
	if _, err := c.Revoke(context.Background(), r.ID, "synthetic test", client.IdempotencyKey()); err != nil {
		t.Fatal(err)
	}
	resp, err := b.Sign()
	status(t, resp, err, http.StatusConflict)
	if got := get(t, c, r.ID); got.State != client.StateRevoked || got.Signers[0].State == client.SignerSigned {
		t.Fatalf("state %s, signer %s", got.State, got.Signers[0].State)
	}
	_, err = session(c, r, "s1", origin+"/done")
	apiStatus(t, err, http.StatusConflict, "")
}

func testSignAfterExpiry(t *testing.T) {
	c, _ := newApp(t, "")
	r := issuedFor(t, c, "parallel", 1, 10*time.Minute)
	b := ready(t, c, r, "s1")
	env.Clock.Advance(11 * time.Minute)
	resp, err := b.Sign()
	status(t, resp, err, http.StatusConflict)
	_, err = c.Revoke(context.Background(), r.ID, "synthetic test", client.IdempotencyKey())
	apiStatus(t, err, http.StatusConflict, "")
	eventually(t, "expiry job", func() bool { return get(t, c, r.ID).State == client.StateExpired })
	if s := get(t, c, r.ID).Signers[0].State; s == client.SignerSigned {
		t.Fatalf("signer %s", s)
	}
}

func testConcurrentSigningSameSigner(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	browsers := []*testenv.Browser{ready(t, c, r, "s1"), ready(t, c, r, "s1")}
	codes := make([]int, len(browsers))
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Go(func() {
			if resp, err := b.Sign(); err == nil {
				codes[i] = resp.Status
			}
		})
	}
	wg.Wait()
	if (codes[0] != http.StatusSeeOther || codes[1] != http.StatusConflict) && (codes[1] != http.StatusSeeOther || codes[0] != http.StatusConflict) {
		t.Fatalf("statuses %v, want one 303 and one 409", codes)
	}
	if got := get(t, c, r.ID); got.State != client.StateCompleted {
		t.Fatalf("state %s", got.State)
	}
}

func testConcurrentSigningParallelSigners(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 3)
	var browsers []*testenv.Browser
	for _, s := range r.Signers {
		browsers = append(browsers, ready(t, c, r, s.Ref))
	}
	codes := make([]int, len(browsers))
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Go(func() {
			if resp, err := b.Sign(); err == nil {
				codes[i] = resp.Status
			}
		})
	}
	wg.Wait()
	for _, s := range codes {
		if s != http.StatusSeeOther {
			t.Fatalf("statuses %v", codes)
		}
	}
	var got *client.SigningRequest
	eventually(t, "artifacts", func() bool { got = get(t, c, r.ID); return got.ArtifactsReady })
	if got.State != client.StateCompleted || got.Sequence != 11 {
		t.Fatalf("state %s sequence %d", got.State, got.Sequence)
	}
	pkg, err := c.Artifact(context.Background(), r.ID, "evidence.zip")
	if err != nil {
		t.Fatal(err)
	}
	if rep := verify.Package(pkg, env.VerifyOptions()); rep.Result != verify.Passed {
		var sb strings.Builder
		_ = rep.WriteText(&sb)
		t.Fatal(sb.String())
	}
	final, err := c.Artifact(context.Background(), r.ID, "final.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if code, rep := verifyAPI(t, c.APIKey, final, pkg); code != 200 || rep.Result != verify.Passed {
		t.Fatalf("POST /v1/verify: %d %+v", code, rep)
	}
	if code, _ := verifyAPI(t, c.APIKey, fixture.SyntheticPDF("other"), pkg); code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched pdf: %d", code)
	}
}

func verifyAPI(t *testing.T, apiKey string, pdf, pkg []byte) (int, verify.Report) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for name, b := range map[string][]byte{"pdf": pdf, "evidence": pkg} {
		part, _ := w.CreateFormFile(name, name)
		_, _ = part.Write(b)
	}
	_ = w.Close()
	req, _ := http.NewRequest(http.MethodPost, env.URL+"/v1/verify", &body)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", w.FormDataContentType())
	code, _, b := send(t, req)
	var rep verify.Report
	_ = json.Unmarshal(b, &rep)
	return code, rep
}

func testSubmitRetryIsIdempotent(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 2)
	b := ready(t, c, r, "s1")
	first, err := b.Sign()
	status(t, first, err, http.StatusSeeOther)
	again, err := b.Sign()
	status(t, again, err, http.StatusSeeOther)
	if again.Location != first.Location {
		t.Fatalf("%q != %q", again.Location, first.Location)
	}
	resp, err := b.Post("/c/decline", nil)
	status(t, resp, err, http.StatusSeeOther)
	got := get(t, c, r.ID)
	if got.State != client.StatePartiallySigned || got.Sequence != 5 {
		t.Fatalf("state %s sequence %d", got.State, got.Sequence)
	}
	resp, err = b.Post("/c/sign", url.Values{"consent": {"yes"}, "nonce": {"forged"}})
	status(t, resp, err, http.StatusForbidden)
}

func testSequentialTurn(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "sequential", 2)
	_, err := session(c, r, "s2", origin+"/done")
	apiStatus(t, err, http.StatusConflict, "signer_not_ready")
	resp, err := ready(t, c, r, "s1").Sign()
	status(t, resp, err, http.StatusSeeOther)
	resp, err = ready(t, c, r, "s2").Sign()
	status(t, resp, err, http.StatusSeeOther)
	if got := get(t, c, r.ID); got.State != client.StateCompleted {
		t.Fatalf("state %s", got.State)
	}
}

func testDecline(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 2)
	b := ready(t, c, r, "s1")
	resp, err := b.Decline("synthetic reason")
	status(t, resp, err, http.StatusSeeOther)
	if u, _ := url.Parse(resp.Location); u.Query().Get("outcome") != "declined" || u.Query().Get("request_id") != r.ID || len(u.Query()) != 2 {
		t.Fatalf("return URL %s", resp.Location)
	}
	got := get(t, c, r.ID)
	if got.State != client.StateDeclined || got.Signers[0].DeclineReason != "synthetic reason" || got.Signers[1].State != client.SignerVoided {
		t.Fatalf("%+v", got)
	}
	_, err = c.Artifact(context.Background(), r.ID, "evidence.zip")
	apiStatus(t, err, http.StatusConflict, "")
}

func testReturnURLMustBeAllowed(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	for _, u := range []string{"https://evil.example.test/x", "javascript:alert(1)", origin + "/x#frag", "/relative"} {
		_, err := session(c, r, "s1", u)
		apiStatus(t, err, http.StatusUnprocessableEntity, "return_url_not_allowed")
	}
}

func post(t *testing.T, key, apiKey, body string) (code int, header http.Header, resp string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, env.URL+"/v1/signing-requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	code, header, b := send(t, req)
	return code, header, string(b)
}

func testIdempotencyKeys(t *testing.T) {
	c, creds := newApp(t, "")
	doc, err := c.UploadDocument(context.Background(), fixture.SyntheticPDF("Synthetic idempotency"), client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	body := func(ref string) string {
		b, _ := json.Marshal(client.CreateSigningRequest{
			DocumentID: doc.ID, Routing: "parallel", ExpiresAt: time.Now().Add(time.Hour),
			Signers: []client.SignerInput{{Ref: ref, Name: "Signer", Email: "idem@example.test", Order: 1}},
		})
		return string(b)
	}
	if code, _, _ := post(t, "", creds.APIKey, body("a")); code != http.StatusBadRequest {
		t.Fatalf("missing key: %d", code)
	}

	key, first := client.IdempotencyKey(), body("a")
	c1, _, b1 := post(t, key, creds.APIKey, first)
	c2, h2, b2 := post(t, key, creds.APIKey, first)
	if c1 != 201 || c2 != 201 || b1 != b2 || h2.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("replay: %d %d %q", c1, c2, h2.Get("Idempotent-Replayed"))
	}
	if c3, _, _ := post(t, key, creds.APIKey, body("b")); c3 != http.StatusUnprocessableEntity {
		t.Fatalf("reused key with other body: %d", c3)
	}
	_, other := newApp(t, "")
	if c4, _, b4 := post(t, key, other.APIKey, first); c4 == 201 && b4 == b1 {
		t.Fatal("idempotency keys leak across applications")
	}

	key, same, ids := client.IdempotencyKey(), body("c"), sync.Map{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			code, _, b := post(t, key, creds.APIKey, same)
			switch code {
			case 201:
				var r client.SigningRequest
				_ = json.Unmarshal([]byte(b), &r)
				ids.Store(r.ID, true)
			case http.StatusConflict:
			default:
				t.Errorf("concurrent: %d %s", code, b)
			}
		})
	}
	wg.Wait()
	n := 0
	ids.Range(func(any, any) bool { n++; return true })
	if n != 1 {
		t.Fatalf("%d distinct requests created", n)
	}
}

func testUploadRejects(t *testing.T) {
	_, creds := newApp(t, "")
	signed, err := os.ReadFile("../../testdata/fixture/final.pdf")
	if err != nil {
		t.Fatal(err)
	}
	encrypted := bytes.Replace(fixture.SyntheticPDF("Synthetic"), []byte("/Info 6 0 R"),
		[]byte("/Info 6 0 R /Encrypt << /Filter /Standard /V 1 /R 2 /O <00> /U <00> /P -4 >>"), 1)
	form := func(name string, parts ...[]byte) []byte {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		_ = mw.SetBoundary("synthetic")
		for _, p := range parts {
			w, _ := mw.CreateFormFile(name, "x.pdf")
			_, _ = w.Write(p)
		}
		_ = mw.Close()
		return b.Bytes()
	}
	mp := "multipart/form-data; boundary=synthetic"
	for name, tc := range map[string]struct {
		body   []byte
		ctype  string
		digest string
		want   int
		code   string
	}{
		"no digest": {fixture.SyntheticPDF("x"), "application/pdf", "", 201, ""},
		"not pdf":   {[]byte("hello"), "application/pdf", "", 422, "pdf_malformed"},
		"wrong ct":  {fixture.SyntheticPDF("x"), "text/plain", "", 415, ""},
		"digest":    {fixture.SyntheticPDF("x"), "application/pdf", strings.Repeat("0", 64), 422, "document_digest_mismatch"},
		"signed":    {signed, "application/pdf", "", 422, "pdf_signed"},
		"encrypted": {encrypted, "application/pdf", "", 422, "pdf_encrypted"},
		"no parts":  {form("file", fixture.SyntheticPDF("x")), mp, "", 400, "invalid_request"},
		"bad form":  {[]byte("--synthetic\r\n"), mp, "", 400, "invalid_request"},
		"part":      {form("pdf", fixture.SyntheticPDF("x"), signed), mp, "", 422, "pdf_signed"},
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, env.URL+"/v1/documents", bytes.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+creds.APIKey)
			req.Header.Set("Content-Type", tc.ctype)
			req.Header.Set("Idempotency-Key", client.IdempotencyKey())
			if tc.digest != "" {
				req.Header.Set("X-Expected-Sha256", tc.digest)
			}
			code, _, b := send(t, req)
			var e struct{ Error client.Error }
			_ = json.Unmarshal(b, &e)
			if code != tc.want || (tc.code != "" && e.Error.Code != tc.code) {
				t.Fatalf("%d %s, want %d %s", code, e.Error.Code, tc.want, tc.code)
			}
		})
	}
}

func testUploadMerged(t *testing.T) {
	c, _ := newApp(t, "")
	ctx, key := context.Background(), client.IdempotencyKey()
	pdfs := [][]byte{fixture.SyntheticPDF("Synthetic one"), fixture.SyntheticPDF("Synthetic two")}
	d1, err := c.UploadDocuments(ctx, pdfs, key)
	if err != nil || d1.Pages != 2 {
		t.Fatalf("%v %+v", err, d1)
	}
	if d2, err := c.UploadDocuments(ctx, pdfs, key); err != nil || d2.ID != d1.ID {
		t.Fatalf("retry: %v %+v", err, d2)
	}
}

func testWebhookRetry(t *testing.T) {
	var calls atomic.Int64
	var mu sync.Mutex
	var got []client.Event
	var secrets []string
	attempted, redelivered := make(chan struct{}), make(chan struct{})
	hooks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(attempted)
			http.Error(w, "synthetic outage", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		ev, err := client.VerifyWebhook(secrets, r.Header, body, env.Clock.Now())
		if err != nil {
			t.Error(err)
			http.Error(w, err.Error(), 400)
			return
		}
		got = append(got, *ev)
		if len(got) == 2 {
			close(redelivered)
		}
	}))
	defer hooks.Close()
	c, creds := newApp(t, hooks.URL)
	mu.Lock()
	secrets = []string{creds.WebhookSecret}
	mu.Unlock()
	r := issued(t, c, "parallel", 1)
	await(t, attempted, "first attempt")
	execSQL(t, `UPDATE webhook_deliveries SET next_attempt_at = 0 WHERE request_id = '`+r.ID+`'`)
	await(t, redelivered, "redelivery")
	mu.Lock()
	defer mu.Unlock()
	if got[0].Type != client.EventRequestIssued || got[0].Sequence != 1 || got[1].Type != client.EventSignerReady || got[1].Sequence != 2 {
		t.Fatalf("%+v", got)
	}
	for i := range got {
		if ev := &got[i]; ev.Request.Sequence != ev.Sequence {
			t.Fatalf("%s payload has request.sequence %d, want %d", ev.Type, ev.Request.Sequence, ev.Sequence)
		}
	}
	if s := got[0].Request.Signers[0].State; s != client.SignerWaiting {
		t.Fatalf("request.issued snapshot shows signer %s, want waiting", s)
	}
	if s := got[1].Request.Signers[0].State; s != client.SignerReady {
		t.Fatalf("signer.ready snapshot shows signer %s, want ready", s)
	}
}

func testSignRequiresDocumentView(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	b := testenv.NewBrowser(env.URL)
	resp, err := b.Open(mustSession(t, c, r, "s1"))
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get("/c")
	status(t, resp, err, http.StatusOK)
	resp, err = b.Post("/c/code", nil)
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get("/c")
	status(t, resp, err, http.StatusOK)
	resp, err = b.Post("/c/verify", url.Values{"code": {env.Mailer.LastCode(email(r, "s1"))}})
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get("/c")
	status(t, resp, err, http.StatusOK)
	resp, err = b.Sign()
	status(t, resp, err, http.StatusConflict)
	if !strings.Contains(resp.Body, "Open the full document before signing.") {
		t.Fatal("missing explanation")
	}
	resp, err = b.Embed("/c/document.pdf")
	status(t, resp, err, http.StatusOK)
	resp, err = b.Get("/c")
	status(t, resp, err, http.StatusOK)
	resp, err = b.Sign()
	status(t, resp, err, http.StatusConflict)
	resp, err = b.Get("/c/document.pdf")
	status(t, resp, err, http.StatusOK)
	resp, err = b.Sign()
	status(t, resp, err, http.StatusSeeOther)
}

func testSignerLockout(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	for session := 0; session < 2; session++ {
		b := testenv.NewBrowser(env.URL)
		resp, err := b.Open(mustSession(t, c, r, "s1"))
		status(t, resp, err, http.StatusSeeOther)
		resp, err = b.Get("/c")
		status(t, resp, err, http.StatusOK)
		resp, err = b.Post("/c/code", nil)
		status(t, resp, err, http.StatusSeeOther)
		resp, err = b.Get("/c")
		status(t, resp, err, http.StatusOK)
		wrong := "000000"
		if env.Mailer.LastCode(email(r, "s1")) == wrong {
			wrong = "111111"
		}
		for i := 0; i < service.CodeAttempts; i++ {
			resp, err = b.Post("/c/verify", url.Values{"code": {wrong}})
			status(t, resp, err, http.StatusUnprocessableEntity)
		}
		if session == 1 {
			resp, err = b.Get("/c")
			status(t, resp, err, http.StatusOK)
			if !strings.Contains(resp.Body, "Too many incorrect codes.") {
				t.Fatal("locked signer is not told")
			}
		}
	}
	_, err := session(c, r, "s1", origin+"/done")
	apiStatus(t, err, http.StatusLocked, "signer_locked")
}

func testSessionCap(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	unopened := mustSession(t, c, r, "s1")
	for range 10 {
		resp, err := testenv.NewBrowser(env.URL).Open(mustSession(t, c, r, "s1"))
		status(t, resp, err, http.StatusSeeOther)
	}
	_, err := session(c, r, "s1", origin+"/done")
	apiStatus(t, err, http.StatusTooManyRequests, "too_many_sessions")
	resp, err := testenv.NewBrowser(env.URL).Open(unopened)
	status(t, resp, err, http.StatusGone)
}

func testResponseHeaders(t *testing.T) {
	_, creds := newApp(t, "")
	for _, path := range []string{"/healthz", "/v1/signing-requests", "/c"} {
		req, _ := http.NewRequest(http.MethodGet, env.URL+path, http.NoBody)
		req.Header.Set("Authorization", "Bearer "+creds.APIKey)
		req.Header.Set("X-Request-Id", "synthetic-id.1")
		_, h, _ := send(t, req)
		for name, want := range map[string]string{
			"X-Content-Type-Options":       "nosniff",
			"Referrer-Policy":              "no-referrer",
			"X-Frame-Options":              "DENY",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
			"Cache-Control":                "no-store",
			"X-Request-Id":                 "synthetic-id.1",
		} {
			if got := h.Get(name); got != want {
				t.Errorf("%s %s: %q, want %q", path, name, got, want)
			}
		}
		if h.Get("Permissions-Policy") == "" {
			t.Errorf("%s: no Permissions-Policy", path)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/healthz", http.NoBody)
	req.Header.Set("X-Request-Id", "bad id with spaces")
	if _, h, _ := send(t, req); h.Get("X-Request-Id") == "" || strings.Contains(h.Get("X-Request-Id"), " ") {
		t.Errorf("unsafe request id echoed: %q", h.Get("X-Request-Id"))
	}
}

func testCeremonyPolicy(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	b := ready(t, c, r, "s1")
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/c", http.NoBody)
	page, err := b.Get("/c")
	status(t, page, err, http.StatusOK)
	if strings.Contains(page.Body, "<style") || strings.Contains(strings.Replace(page.Body, `<script src="/c/signature.js" defer></script>`, "", 1), "<script") || strings.Contains(page.Body, " style=") {
		t.Fatal("ceremony page has inline script or style")
	}
	_, h, _ := send(t, req)
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'", "style-src 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	css, err := b.Get("/c/style.css")
	status(t, css, err, http.StatusOK)
	if !strings.Contains(css.Body, "--brand") {
		t.Error("stylesheet lacks the brand color")
	}
}

func testPrintedSignature(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	b := ready(t, c, r, "s1")
	form := url.Values{"consent": {"yes"}}
	for _, bad := range []string{"[]", "[[[0,0],[721,1]]]", "[[[1,2]]]", "[[[0,0],[2]]]", "[[[0,0]," + strings.Repeat("[2,3],", 1023) + "[1,2]]]"} {
		form.Set("drawing", bad)
		resp, err := b.Post("/c/sign", form)
		status(t, resp, err, http.StatusUnprocessableEntity)
	}
	form.Set("drawing", "[[[25,80],[60,12],[72,98]],[[48,34],[97,22]]]")
	resp, err := b.Post("/c/sign", form)
	status(t, resp, err, http.StatusSeeOther)
	eventually(t, "sealed drawing", func() bool { return get(t, c, r.ID).ArtifactsReady })
	final, err := c.Artifact(t.Context(), r.ID, "final.pdf")
	if err != nil || !bytes.Contains(final, []byte("60 12 l 72 98 l S")) || !bytes.Contains(final, []byte("48 34 m")) {
		t.Fatalf("missing drawing: %v", err)
	}
	pkg, err := c.Artifact(t.Context(), r.ID, "evidence.zip")
	if err != nil || verify.Package(pkg, env.VerifyOptions()).Result != verify.Passed {
		t.Fatalf("verification failed: %v", err)
	}
}

func testPlacedSignatures(t *testing.T) {
	c, _ := newApp(t, "")
	ctx := t.Context()
	doc, err := c.UploadDocuments(ctx, [][]byte{fixture.SyntheticPDF("First"), fixture.SyntheticPDF("Second")}, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	in := client.CreateSigningRequest{DocumentID: doc.ID, Routing: "parallel", ExpiresAt: env.Clock.Now().Add(time.Hour), Signers: []client.SignerInput{
		{Ref: "a", Name: "First", Email: "first@example.test"}, {Ref: "b", Name: "Second", Email: "second@example.test"},
	}}
	a := client.SignatureField{Signer: "a", Page: 1, X: 1000, Y: 2000, Width: 2400, Height: 700}
	b := client.SignatureField{Signer: "b", Page: 2, X: 4000, Y: 7000, Width: 2400, Height: 700}
	empty, _ := http.NewRequest(http.MethodPost, env.URL+"/v1/signing-requests", strings.NewReader(
		`{"document_id":"`+doc.ID+`","signers":[{"ref":"a","name":"First","email":"first@example.test"}],"signature_fields":[]}`))
	empty.Header.Set("Authorization", "Bearer "+c.APIKey)
	empty.Header.Set("Content-Type", "application/json")
	empty.Header.Set("Idempotency-Key", client.IdempotencyKey())
	if code, _, body := send(t, empty); code != http.StatusUnprocessableEntity {
		t.Fatalf("empty signature_fields: %d %s", code, body)
	}
	for _, bad := range []client.SignatureField{
		{Signer: "c", Page: 2, Width: 2400, Height: 700},
		{Signer: "b", Page: 3, Width: 2400, Height: 700},
		{Signer: "b", Page: 1, X: 1200, Y: 2200, Width: 2400, Height: 700},
		{Signer: "b", Page: 1, X: 9000, Width: 2400, Height: 700},
		a,
	} {
		in.SignatureFields = []client.SignatureField{a, bad}
		if _, err = c.CreateSigningRequest(ctx, in, client.IdempotencyKey()); err == nil {
			t.Fatalf("accepted invalid field %+v", bad)
		}
	}
	second := a
	second.Page = 2
	in.SignatureFields = []client.SignatureField{a, second, b}
	r, err := c.CreateSigningRequest(ctx, in, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	r, err = c.Issue(ctx, r.ID, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	for i, ref := range []string{"a", "b"} {
		browser := ready(t, c, r, ref)
		page, requestErr := browser.Get("/c")
		status(t, page, requestErr, http.StatusOK)
		if !strings.Contains(page.Body, "Draw once") || strings.Contains(page.Body, "Draw your signature (optional)") {
			t.Fatal("expected instructions for assigned signatures")
		}
		if strings.Count(page.Body, "<rect ") != 2-i {
			t.Fatal("incorrect signer locations")
		}
		form := url.Values{"consent": {"yes"}}
		resp, requestErr := browser.Post("/c/sign", form)
		status(t, resp, requestErr, http.StatusUnprocessableEntity)
		form.Set("drawing", fmt.Sprintf("[[[%d,80],[60,12],[72,98]]]", 25+i))
		resp, requestErr = browser.Post("/c/sign", form)
		status(t, resp, requestErr, http.StatusSeeOther)
	}
	eventually(t, "sealed fields", func() bool { return get(t, c, r.ID).ArtifactsReady })
	final, err := c.Artifact(ctx, r.ID, "final.pdf")
	if err != nil || bytes.Count(final, []byte("25 80 m")) != 3 || bytes.Count(final, []byte("26 80 m")) != 2 {
		t.Fatalf("incorrect signature counts: %v", err)
	}
	pkg, err := c.Artifact(ctx, r.ID, "evidence.zip")
	if err != nil || verify.Package(pkg, env.VerifyOptions()).Result != verify.Passed {
		t.Fatalf("verification failed: %v", err)
	}
}

func testEmailPolicy(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1)
	session, err := c.CreateSession(t.Context(), r.ID, "s1", client.CreateSession{ReturnURL: origin + "/done", Assertion: client.Assertion{
		Subject: "demo", Email: email(r, "s1"), Method: "verified_login", AuthenticatedAt: env.Clock.Now(), Assurance: client.AssuranceAppSession,
	}}, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	b := testenv.NewBrowser(env.URL)
	res, err := b.Open(session.URL)
	status(t, res, err, http.StatusSeeOther)
	res, err = b.Get("/c/document.pdf")
	status(t, res, err, http.StatusConflict)
	res, err = b.Get("/c")
	status(t, res, err, http.StatusOK)
	if !strings.Contains(res.Body, "/c/code") {
		t.Fatal("request must still require an email code")
	}
}

func testAppSession(t *testing.T) {
	ctx := t.Context()
	c, _ := newApp(t, "")
	doc, err := c.UploadDocument(ctx, fixture.SyntheticPDF(t.Name()), client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	in := client.CreateSigningRequest{
		DocumentID: doc.ID, Assurance: client.AssuranceAppSession,
		Routing: "parallel", ExpiresAt: env.Clock.Now().Add(time.Hour), Signers: []client.SignerInput{
			{Ref: "a", Name: "Demo", Email: "demo-session@example.test"},
		},
	}
	in.ConsentVersion = "v1"
	if _, err = c.CreateSigningRequest(ctx, in, client.IdempotencyKey()); err == nil {
		t.Fatal("accepted email_code consent")
	}
	in.ConsentVersion = ""
	if plain, perr := c.CreateSigningRequest(ctx, in, client.IdempotencyKey()); perr != nil || plain.ConsentVersion != "v3" {
		t.Fatalf("default consent: %+v %v", plain, perr)
	}
	in.SignatureFields = []client.SignatureField{{Signer: "a", Page: 1, Width: 2400, Height: 700}}
	r, err := c.CreateSigningRequest(ctx, in, client.IdempotencyKey())
	if err != nil || r.ConsentVersion != "v4" {
		t.Fatalf("field consent: %+v %v", r, err)
	}
	r, err = c.Issue(ctx, r.ID, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	open := func(age time.Duration) *testenv.Browser {
		session, e := c.CreateSession(ctx, r.ID, "a", client.CreateSession{ReturnURL: origin + "/done", Assertion: client.Assertion{
			Subject: "demo", Email: email(r, "a"), Method: "verified_login", AuthenticatedAt: env.Clock.Now().Add(-age), Assurance: client.AssuranceAppSession,
		}}, client.IdempotencyKey())
		if e != nil {
			t.Fatal(e)
		}
		_, fragment, _ := strings.Cut(session.URL, "#")
		token, nonce, _ := strings.Cut(fragment, ".")
		b := testenv.NewBrowser(env.URL)
		res, e := b.Get(session.URL)
		status(t, res, e, http.StatusOK)
		form := url.Values{"token": {token}, "nonce": {nonce}}
		res, e = b.Post("/handoff", form)
		status(t, res, e, http.StatusSeeOther)
		res, e = b.Get("/c")
		status(t, res, e, http.StatusOK)
		return b
	}
	b := open(31 * time.Minute)
	if !strings.Contains(b.Page(), "/c/verify") {
		t.Fatal("stale login should require a code")
	}
	res, e := b.Get("/c/document.pdf")
	status(t, res, e, http.StatusConflict)
	b = open(29 * time.Minute)
	env.Clock.Advance(2 * time.Minute)
	res, e = b.Post("/c/sign", url.Values{"consent": {"yes"}, "drawing": {"[[[10,90],[20,12],[32,86]]]"}})
	status(t, res, e, http.StatusGone)
	b = open(time.Minute)
	if !strings.Contains(b.Page(), "/c/sign") || strings.Contains(b.Page(), "<iframe") {
		t.Fatal("expected signature without repeated review")
	}
	res, e = b.Post("/c/sign", url.Values{"drawing": {"[[[10,90],[20,12],[32,86]]]"}})
	status(t, res, e, http.StatusUnprocessableEntity)
	res, e = b.Post("/c/sign", url.Values{"consent": {"yes"}})
	status(t, res, e, http.StatusUnprocessableEntity)
	res, e = b.Post("/c/sign", url.Values{"consent": {"yes"}, "drawing": {"[[[10,90],[20,12],[32,86]]]"}})
	status(t, res, e, http.StatusSeeOther)
	eventually(t, "sealed verified session", func() bool { return get(t, c, r.ID).ArtifactsReady })
	pkg, err := c.Artifact(ctx, r.ID, "evidence.zip")
	if err != nil {
		t.Fatal(err)
	}
	report := verify.Package(pkg, env.VerifyOptions())
	details := strings.Join(report.Get(verify.CheckAttribution).Details, " ")
	if report.Result != verify.Passed || !strings.Contains(details, "verified login") || strings.Contains(details, "attempt") {
		t.Fatalf("unexpected evidence: %v", report)
	}
}

func testInvitation(t *testing.T) {
	ctx := context.Background()
	c, _ := newApp(t, "")
	n := seq.Add(1)
	doc, err := c.UploadDocument(ctx, fixture.SyntheticPDF("Synthetic agreement", t.Name(), fmt.Sprint(n)), client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	a, b := fmt.Sprintf("a-%d@example.test", n), fmt.Sprintf("b-%d@example.test", n)
	r, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
		DocumentID: doc.ID, Routing: "sequential", InviteByEmail: true,
		Signers: []client.SignerInput{{Ref: "a", Name: "Signer A", Email: a}, {Ref: "b", Name: "Signer B", Email: b}},
	}, client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	if !r.InviteByEmail || r.ExpiresAt.Before(env.Clock.Now().Add(29*24*time.Hour)) {
		t.Fatalf("defaults: invite %v, expires %v", r.InviteByEmail, r.ExpiresAt)
	}
	if _, err = c.Issue(ctx, r.ID, client.IdempotencyKey()); err != nil {
		t.Fatal(err)
	}
	link := waitInvite(t, a)
	if env.Mailer.LastInvite(b) != "" {
		t.Fatal("the second signer was invited before their turn")
	}
	if resp, gerr := testenv.NewBrowser(env.URL).Get(link + "x"); gerr != nil || resp.Status != http.StatusGone {
		t.Fatalf("tampered link: %v %v", resp, gerr)
	}
	if _, err = testenv.NewBrowser(env.URL).Open(link); err != nil {
		t.Fatal(err)
	}
	br := testenv.NewBrowser(env.URL)
	if resp, rerr := br.Ready(link, env.Mailer, a); rerr != nil || resp.Status != http.StatusOK {
		t.Fatalf("a second device must be able to use the link: %v %v", resp, rerr)
	}
	if resp, serr := br.Sign(); serr != nil || resp.Status != http.StatusSeeOther {
		t.Fatalf("sign: %v %v", resp, serr)
	}
	if strings.Contains(br.Page(), `class="continue"`) {
		t.Fatal("an invitation has no app to return to")
	}
	if resp, oerr := testenv.NewBrowser(env.URL).Open(link); oerr != nil || resp.Status < 400 {
		t.Fatalf("a used invitation must stop working: %v %v", resp, oerr)
	}
	waitInvite(t, b)
	var got *client.SigningRequest
	for range 200 {
		if got, err = c.GetSigningRequest(ctx, r.ID); err == nil && got.Signers[1].InvitedAt != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil || got.Signers[0].InvitedAt == nil || got.Signers[1].InvitedAt == nil {
		t.Fatalf("invited_at: %+v %v", got, err)
	}
	var evs []storage.Event
	if err = env.Store.Tx(ctx, func(x storage.Tx) error { evs, err = x.Events(ctx, r.ID); return err }); err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.Type == client.EventSignerSigned && !strings.Contains(string(e.Raw), `"method":"`+service.InviteMethod+`"`) {
			t.Fatalf("evidence must record the invitation: %s", e.Raw)
		}
	}
	if _, err = c.CreateSession(ctx, r.ID, "b", client.CreateSession{
		Assertion: client.Assertion{Subject: "u", Email: b, Method: service.InviteMethod, AuthenticatedAt: time.Now()},
		ReturnURL: origin + "/done",
	}, client.IdempotencyKey()); err == nil {
		t.Fatal("apps must not claim the invitation method")
	}
	if _, err = c.CreateSigningRequest(ctx, client.CreateSigningRequest{
		DocumentID: doc.ID, InviteByEmail: true, Assurance: client.AssuranceAppSession, ConsentVersion: "v3",
		Signers: []client.SignerInput{{Ref: "a", Name: "Signer A", Email: a}},
	}, client.IdempotencyKey()); err == nil {
		t.Fatal("invite_by_email must require email_code")
	}
}

func waitInvite(t *testing.T, addr string) string {
	t.Helper()
	for range 200 {
		if l := env.Mailer.LastInvite(addr); l != "" {
			return l
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("no invitation for %s", addr)
	return ""
}

func testStartSigning(t *testing.T) {
	ctx := context.Background()
	c, _ := newApp(t, "")
	pdf := fixture.SyntheticPDF("Synthetic agreement", t.Name(), fmt.Sprint(seq.Add(1)))
	in := client.CreateSigningRequest{Signers: []client.SignerInput{{Ref: "s1", Name: "Signer", Email: "start-signing@example.test"}}}
	key := "contract-" + fmt.Sprint(seq.Add(1))
	r, err := c.StartSigning(ctx, pdf, in, key)
	if err != nil || r.State != client.StateIssued {
		t.Fatalf("start: %+v %v", r, err)
	}
	again, err := c.StartSigning(ctx, pdf, in, key)
	if err != nil || again.ID != r.ID {
		t.Fatalf("a retry with the same key must return the same request: %+v %v", again, err)
	}
	link, err := session(c, r, "s1", origin+"/done")
	if err != nil {
		t.Fatal(err)
	}
	b := testenv.NewBrowser(env.URL)
	if _, err = b.Ready(link, env.Mailer, "start-signing@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Sign(); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if done, werr := c.WaitForArtifacts(wctx, r.ID, 50*time.Millisecond); werr != nil || !done.ArtifactsReady {
		t.Fatalf("wait: %+v %v", done, werr)
	}
	one, err := c.StartSigning(ctx, pdf, in, "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := c.StartSigning(ctx, pdf, in, "")
	if err != nil || two.ID == one.ID {
		t.Fatalf("calls without a key must be independent: %v", err)
	}
	other, err := c.StartSigning(ctx, pdf, in, key+"-revoked")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Revoke(ctx, other.ID, "synthetic", client.IdempotencyKey()); err != nil {
		t.Fatal(err)
	}
	if _, err = c.WaitForArtifacts(wctx, other.ID, 50*time.Millisecond); !errors.Is(err, client.ErrRequestEnded) {
		t.Fatalf("a revoked request must end the wait: %v", err)
	}
	_, err = c.CreateSession(ctx, r.ID, "s1", client.CreateSession{
		Assertion: client.Assertion{Subject: "u", Email: "start-signing@example.test", Method: "password", AuthenticatedAt: time.Now()},
		ReturnURL: "https://elsewhere.example.test/done",
	}, client.IdempotencyKey())
	var apiErr *client.Error
	if !errors.As(err, &apiErr) || apiErr.Hint == "" {
		t.Fatalf("common mistakes need a hint: %v", err)
	}
}

func testHealth(t *testing.T) {
	resp, err := http.Get(env.URL + "/readyz") //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("readyz: %d", resp.StatusCode)
	}
	blobs, err := blob.Open(context.Background(), "file:"+t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keys := *env.Keys
	keys.DevTSA = nil
	s := service.New(env.Store, service.Config{Keys: &keys, TSAURL: env.TSAURL, Blobs: blobs, Mailer: env.Mailer})
	got := map[string]string{}
	for _, c := range s.Diagnose(context.Background()) {
		got[c.Name] = c.Status
	}
	want := map[string]string{"database": "ok", "document store": "ok", "document store write": "ok", "signing keys": "ok", "timestamp authority": "ok", "mail relay": "warn", "webhook queue": "ok"}
	for name, status := range want {
		if got[name] != status {
			t.Errorf("%s: %s, want %s", name, got[name], status)
		}
	}
	s = service.New(env.Store, service.Config{Keys: &keys, TSAURL: "http://127.0.0.1:1", Blobs: blobs, Mailer: env.Mailer})
	for _, c := range s.Diagnose(context.Background()) {
		if c.Name == "timestamp authority" && c.Status != service.CheckFail {
			t.Error("an unreachable timestamp authority must fail")
		}
	}
}
