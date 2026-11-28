package httpapi_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"sync"
	"testing"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/testenv"
)

var (
	once    sync.Once
	env     *testenv.Env
	apiKey  string
	cleanup []func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	for _, f := range cleanup {
		f()
	}
	os.Exit(code)
}

func start(tb testing.TB) {
	tb.Helper()
	once.Do(func() {
		ctx := context.Background()
		url, drop, err := testenv.Database(ctx, "sqlite")
		if err != nil {
			tb.Fatal(err)
		}
		cleanup = append(cleanup, drop)
		if env, err = testenv.Start(ctx, url); err != nil {
			tb.Fatal(err)
		}
		cleanup = append(cleanup, env.Close)
		creds, err := env.Service.CreateApplication(ctx, appSettings())
		if err != nil {
			tb.Fatal(err)
		}
		apiKey = creds.APIKey
	})
}

func post(tb testing.TB, path string, body []byte) int {
	tb.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, env.URL+path, bytes.NewReader(body))
	if err != nil {
		tb.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", client.IdempotencyKey())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		tb.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// FuzzJSONBodies feeds arbitrary bodies to the endpoints that decode JSON.
// Whatever the input, the server answers without a 5xx.
func FuzzJSONBodies(f *testing.F) {
	for _, seed := range []string{
		``, `{}`, `[]`, `null`, `"x"`, `{"document_id":1}`, `{"signers":[{}]}`,
		`{"document_id":"doc_x","routing":"parallel","expires_at":"2030-01-01T00:00:00Z","signers":[{"ref":"a","name":"n","email":"a@example.test"}]}`,
		`{"assertion":{},"return_url":"https://app.example.test/x"}`, `{"assertion":null,"return_url":""}`,
		`{"reason":"` + string(make([]byte, 2000)) + `"}`, "{\"metadata\":\x00}", `{"expires_at":"x"}`,
	} {
		f.Add([]byte(seed))
	}
	paths := []string{
		"/v1/signing-requests",
		"/v1/signing-requests/req_x/revoke",
		"/v1/signing-requests/req_x/issue",
		"/v1/signing-requests/req_x/signers/s1/sessions",
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		start(t)
		for _, p := range paths {
			if code := post(t, p, body); code >= 500 {
				t.Fatalf("POST %s: status %d for body %q", p, code, body)
			}
		}
	})
}
