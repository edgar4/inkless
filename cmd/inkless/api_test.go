package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPI(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer ink_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		got = append(got, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		if r.Method == http.MethodPost && r.Header.Get("Idempotency-Key") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/final.pdf") {
			w.Header().Set("Content-Type", "application/pdf")
			_, _ = w.Write([]byte("%PDF-1.7"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"req_1","state":"revoked","data":[]}`))
	}))
	defer srv.Close()
	t.Setenv("INKLESS_API_URL", srv.URL)
	t.Setenv("INKLESS_API_KEY", "ink_test")
	out := filepath.Join(t.TempDir(), "final.pdf")

	for _, args := range [][]string{
		{"api", "get", "req_1"},
		{"api", "list", "-since", "2026-11-01T00:00:00Z"},
		{"api", "artifact", "-out", out, "req_1", "final.pdf"},
		{"api", "deliveries"},
		{"api", "revoke", "-reason", "sent by mistake", "req_1"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
	}
	want := []string{
		"GET /v1/signing-requests/req_1 ",
		"GET /v1/signing-requests?updated_since=2026-11-01T00%3A00%3A00Z ",
		"GET /v1/signing-requests/req_1/artifacts/final.pdf ",
		"GET /v1/webhook-deliveries?state=failed ",
		`POST /v1/signing-requests/req_1/revoke {"reason":"sent by mistake"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s", strings.Join(got, "\n"))
	}
	if b, err := os.ReadFile(out); err != nil || string(b) != "%PDF-1.7" {
		t.Fatalf("artifact: %q %v", b, err)
	}
	t.Setenv("INKLESS_API_KEY", "ink_wrong")
	var buf bytes.Buffer
	if code := run([]string{"api", "get", "req_1"}, &buf, &buf); code != 1 {
		t.Fatalf("unauthorized: exit %d: %s", code, buf.String())
	}
}

func TestAPIUsage(t *testing.T) {
	t.Setenv("INKLESS_API_KEY", "")
	for args, want := range map[string]string{
		"get req_1":                "INKLESS_API_KEY is required",
		"get":                      "usage:",
		"artifact req_1 final.pdf": "-out is required",
		"revoke req_1":             "-reason is required",
		"list -since yesterday":    "-since:",
		"nope":                     "usage:",
	} {
		var buf bytes.Buffer
		if code := run(append([]string{"api"}, strings.Fields(args)...), &buf, &buf); code != 2 || !strings.Contains(buf.String(), want) {
			t.Fatalf("%s: exit %d: %s", args, code, buf.String())
		}
	}
}
