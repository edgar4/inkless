package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/testenv"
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
				{"SignAfterRevoke", testSignAfterRevoke},
				{"SignAfterExpiry", testSignAfterExpiry},
				{"ConcurrentSigningSameSigner", testConcurrentSigningSameSigner},
				{"ConcurrentSigningParallelSigners", testConcurrentSigningParallelSigners},
				{"SubmitRetryIsIdempotent", testSubmitRetryIsIdempotent},
				{"SequentialTurn", testSequentialTurn},
				{"Decline", testDecline},
				{"ReturnURLMustBeAllowed", testReturnURLMustBeAllowed},
				{"IdempotencyKeys", testIdempotencyKeys},
				{"UploadRejects", testUploadRejects},
				{"WebhookRetry", testWebhookRetry},
			} {
				t.Run(tc.name, tc.fn)
			}
		})
	}
}

var seq atomic.Int64

func newApp(t *testing.T, webhook string) (*client.Client, *service.Credentials) {
	t.Helper()
	creds, err := env.Service.CreateApplication(context.Background(), service.ApplicationSettings{
		Name: "Synthetic App " + t.Name(), WebhookURL: webhook, AllowedOrigins: []string{origin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &client.Client{BaseURL: env.URL, APIKey: creds.APIKey}, creds
}

func issued(t *testing.T, c *client.Client, routing string, signers int, ttl time.Duration) *client.SigningRequest {
	t.Helper()
	ctx := context.Background()
	n := seq.Add(1)
	doc, err := c.UploadDocument(ctx, fixture.SyntheticPDF("Synthetic agreement", t.Name(), fmt.Sprint(n)), client.IdempotencyKey())
	if err != nil {
		t.Fatal(err)
	}
	in := client.CreateSigningRequest{DocumentID: doc.ID, Routing: routing, ExpiresAt: time.Now().Add(ttl)}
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

func status(t *testing.T, r *testenv.Response, err error, want int) *testenv.Response {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != want {
		t.Fatalf("status %d, want %d", r.Status, want)
	}
	return r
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
	r := issued(t, c, "parallel", 1, time.Hour)
	link := mustSession(t, c, r, "s1")
	if !strings.HasPrefix(link, env.URL+"/s/") || strings.Contains(link, r.ID) || strings.Contains(link, "example.test") {
		t.Fatalf("link leaks data: %s", link)
	}
	b := testenv.NewBrowser(env.URL)
	resp, err := b.Get(link)
	status(t, resp, err, http.StatusSeeOther)
	resp, err = b.Get(link)
	status(t, resp, err, http.StatusGone)
	resp, err = testenv.NewBrowser(env.URL).Get(link)
	status(t, resp, err, http.StatusGone)
}

func testReplayedCode(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1, time.Hour)
	b1 := ready(t, c, r, "s1")
	code := env.Mailer.LastCode(email(r, "s1"))

	b2 := testenv.NewBrowser(env.URL)
	resp, err := b2.Get(mustSession(t, c, r, "s1"))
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
	r := issued(t, c, "parallel", 1, time.Hour)
	b := testenv.NewBrowser(env.URL)
	resp, err := b.Get(mustSession(t, c, r, "s1"))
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
	resp, err = b.Post("/c/verify", url.Values{"code": {code}})
	status(t, resp, err, http.StatusTooManyRequests)
	resp, err = b.Get("/c/document.pdf")
	status(t, resp, err, http.StatusConflict)
}

func testSignAfterRevoke(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1, time.Hour)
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
	r := issued(t, c, "parallel", 1, 3*time.Second)
	b := ready(t, c, r, "s1")
	time.Sleep(time.Until(r.ExpiresAt) + 100*time.Millisecond)
	resp, err := b.Sign()
	status(t, resp, err, http.StatusConflict)
	eventually(t, "expiry job", func() bool { return get(t, c, r.ID).State == client.StateExpired })
	if s := get(t, c, r.ID).Signers[0].State; s == client.SignerSigned {
		t.Fatalf("signer %s", s)
	}
}

func testConcurrentSigningSameSigner(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 1, time.Hour)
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
	if !(codes[0] == http.StatusSeeOther && codes[1] == http.StatusConflict) && !(codes[1] == http.StatusSeeOther && codes[0] == http.StatusConflict) {
		t.Fatalf("statuses %v, want one 303 and one 409", codes)
	}
	if got := get(t, c, r.ID); got.State != client.StateCompleted {
		t.Fatalf("state %s", got.State)
	}
}

func testConcurrentSigningParallelSigners(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 3, time.Hour)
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
	req.Header.Set("Idempotency-Key", client.IdempotencyKey())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rep verify.Report
	_ = json.NewDecoder(resp.Body).Decode(&rep)
	return resp.StatusCode, rep
}

func testSubmitRetryIsIdempotent(t *testing.T) {
	c, _ := newApp(t, "")
	r := issued(t, c, "parallel", 2, time.Hour)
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
	r := issued(t, c, "sequential", 2, time.Hour)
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
	r := issued(t, c, "parallel", 2, time.Hour)
	b := ready(t, c, r, "s1")
	resp, err := b.Post("/c/decline", url.Values{"reason": {"synthetic reason"}})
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
	r := issued(t, c, "parallel", 1, time.Hour)
	for _, u := range []string{"https://evil.example.test/x", "javascript:alert(1)", origin + "/x#frag", "/relative"} {
		_, err := session(c, r, "s1", u)
		apiStatus(t, err, http.StatusUnprocessableEntity, "return_url_not_allowed")
	}
}

func post(t *testing.T, key, apiKey, path, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, env.URL+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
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
	resp, _ := post(t, "", creds.APIKey, "/v1/signing-requests", body("a"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing key: %d", resp.StatusCode)
	}

	key, first := client.IdempotencyKey(), body("a")
	r1, b1 := post(t, key, creds.APIKey, "/v1/signing-requests", first)
	r2, b2 := post(t, key, creds.APIKey, "/v1/signing-requests", first)
	if r1.StatusCode != 201 || r2.StatusCode != 201 || b1 != b2 || r2.Header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("replay: %d %d %q", r1.StatusCode, r2.StatusCode, r2.Header.Get("Idempotent-Replayed"))
	}
	r3, _ := post(t, key, creds.APIKey, "/v1/signing-requests", body("b"))
	if r3.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("reused key with other body: %d", r3.StatusCode)
	}
	_, other := newApp(t, "")
	if r4, b4 := post(t, key, other.APIKey, "/v1/signing-requests", first); r4.StatusCode == 201 && b4 == b1 {
		t.Fatal("idempotency keys leak across applications")
	}

	key, same, ids := client.IdempotencyKey(), body("c"), sync.Map{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			resp, b := post(t, key, creds.APIKey, "/v1/signing-requests", same)
			switch resp.StatusCode {
			case 201:
				var r client.SigningRequest
				_ = json.Unmarshal([]byte(b), &r)
				ids.Store(r.ID, true)
			case http.StatusConflict:
			default:
				t.Errorf("concurrent: %d %s", resp.StatusCode, b)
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
	for name, tc := range map[string]struct {
		body   []byte
		ctype  string
		digest string
		want   int
		code   string
	}{
		"not pdf":   {[]byte("hello"), "application/pdf", "", 422, "pdf_malformed"},
		"wrong ct":  {fixture.SyntheticPDF("x"), "text/plain", "", 415, ""},
		"digest":    {fixture.SyntheticPDF("x"), "application/pdf", strings.Repeat("0", 64), 422, "document_digest_mismatch"},
		"signed":    {signed, "application/pdf", "", 422, "pdf_signed"},
		"encrypted": {encrypted, "application/pdf", "", 422, "pdf_encrypted"},
	} {
		t.Run(name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, env.URL+"/v1/documents", bytes.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+creds.APIKey)
			req.Header.Set("Content-Type", tc.ctype)
			req.Header.Set("Idempotency-Key", client.IdempotencyKey())
			if tc.digest == "" {
				sum := sha256.Sum256(tc.body)
				tc.digest = hex.EncodeToString(sum[:])
			}
			req.Header.Set("X-Expected-Sha256", tc.digest)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var e struct{ Error client.Error }
			_ = json.NewDecoder(resp.Body).Decode(&e)
			if resp.StatusCode != tc.want || (tc.code != "" && e.Error.Code != tc.code) {
				t.Fatalf("%d %s, want %d %s", resp.StatusCode, e.Error.Code, tc.want, tc.code)
			}
		})
	}
}

func testWebhookRetry(t *testing.T) {
	var calls atomic.Int64
	var mu sync.Mutex
	var got []client.Event
	var secrets []string
	hooks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "synthetic outage", http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		ev, err := client.VerifyWebhook(secrets, r.Header, body, time.Now())
		if err != nil {
			t.Error(err)
			http.Error(w, err.Error(), 400)
			return
		}
		got = append(got, *ev)
	}))
	defer hooks.Close()
	c, creds := newApp(t, hooks.URL)
	mu.Lock()
	secrets = []string{creds.WebhookSecret}
	mu.Unlock()
	r := issued(t, c, "parallel", 1, time.Hour)
	eventually(t, "first attempt", func() bool { return calls.Load() >= 1 })
	if _, err := env.Store.(interface{ DB() *sql.DB }).DB().Exec(`UPDATE webhook_deliveries SET next_attempt_at = 0 WHERE request_id = '` + r.ID + `'`); err != nil {
		t.Fatal(err)
	}
	eventually(t, "redelivery", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })
	mu.Lock()
	defer mu.Unlock()
	if got[0].Type != client.EventRequestIssued || got[0].Sequence != 1 || got[1].Type != client.EventSignerReady || got[1].Sequence != 2 {
		t.Fatalf("%+v", got)
	}
}
