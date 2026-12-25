package client_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/client"
)

type seen struct {
	method, rawPath, query, auth, idem, contentType, sha string
	body                                                 string
}

func serve(t *testing.T, status int, resp string) (*client.Client, *seen) {
	t.Helper()
	var got seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = seen{
			r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key"),
			r.Header.Get("Content-Type"), r.Header.Get("X-Expected-Sha256"), string(b),
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	c := client.New(srv.URL, "key_test")
	return c, &got
}

func TestNewDefaultTimeout(t *testing.T) {
	c := client.New("https://inkless.example.test/", "k")
	if c.HTTP == nil || c.HTTP.Timeout != client.DefaultTimeout || client.DefaultTimeout != 30*time.Second {
		t.Fatalf("unexpected http client: %+v", c.HTTP)
	}
	if c.BaseURL != "https://inkless.example.test" {
		t.Fatalf("base URL keeps its trailing slash: %q", c.BaseURL)
	}
}

func TestSuccess(t *testing.T) {
	ctx := context.Background()
	t.Run("upload", func(t *testing.T) {
		c, got := serve(t, 201, `{"id":"doc_1","sha256":"abc","size":3,"pages":1}`)
		d, err := c.UploadDocument(ctx, []byte("pdf"), "idem-1")
		if err != nil || d.ID != "doc_1" {
			t.Fatalf("%v %+v", err, d)
		}
		if got.method != "POST" || got.rawPath != "/v1/documents" || got.auth != "Bearer key_test" || got.idem != "idem-1" ||
			got.contentType != "application/pdf" || got.body != "pdf" ||
			got.sha != sha256Hex("pdf") {
			t.Fatalf("request: %+v", got)
		}
	})
	t.Run("upload merged", func(t *testing.T) {
		c, got := serve(t, 201, `{"id":"doc_1","sha256":"abc","size":3,"pages":2}`)
		if _, err := c.UploadDocuments(ctx, [][]byte{[]byte("a"), []byte("b")}, "idem-1"); err != nil {
			t.Fatal(err)
		}
		first := *got
		if _, err := c.UploadDocuments(ctx, [][]byte{[]byte("a"), []byte("b")}, "idem-1"); err != nil {
			t.Fatal(err)
		}
		if *got != first || !strings.HasPrefix(got.contentType, "multipart/form-data; boundary=") || got.sha != sha256Hex(got.body) ||
			strings.Count(got.body, `name="pdf"`) != 2 {
			t.Fatalf("request: %+v", got)
		}
	})
	t.Run("create generates idempotency key", func(t *testing.T) {
		c, got := serve(t, 201, `{"id":"req_1","state":"draft"}`)
		r, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{DocumentID: "doc_1", Routing: client.RoutingParallel}, "")
		if err != nil || r.State != client.StateDraft {
			t.Fatalf("%v %+v", err, r)
		}
		if len(got.idem) != 32 || got.contentType != "application/json" || !strings.Contains(got.body, `"routing":"parallel"`) {
			t.Fatalf("request: %+v", got)
		}
	})
	t.Run("get sends no idempotency key", func(t *testing.T) {
		c, got := serve(t, 200, `{"id":"req_1","state":"issued"}`)
		if _, err := c.GetSigningRequest(ctx, "req_1"); err != nil || got.idem != "" || got.method != "GET" {
			t.Fatalf("%v %+v", err, got)
		}
	})
	t.Run("list", func(t *testing.T) {
		c, got := serve(t, 200, `{"data":[],"next_cursor":"n"}`)
		l, err := c.ListSigningRequests(ctx, time.Unix(0, 0), "cur")
		if err != nil || l.NextCursor != "n" {
			t.Fatalf("%v %+v", err, l)
		}
		q, _ := url.ParseQuery(got.query)
		if q.Get("cursor") != "cur" || q.Get("updated_since") != "1970-01-01T00:00:00Z" {
			t.Fatalf("query %q", got.query)
		}
	})
	t.Run("artifact", func(t *testing.T) {
		c, _ := serve(t, 200, "%PDF-bytes")
		b, err := c.Artifact(ctx, "req_1", "final.pdf")
		if err != nil || string(b) != "%PDF-bytes" {
			t.Fatalf("%v %q", err, b)
		}
	})
}

func TestAPIError(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		status       int
		body         string
		code, detail string
	}{
		"decoded":      {409, `{"error":{"code":"invalid_state","message":"not draft"}}`, "invalid_state", "not draft"},
		"not json":     {502, `<html>`, "http_error", "Bad Gateway"},
		"missing code": {400, `{"error":{"message":"x"}}`, "http_error", "Bad Request"},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := serve(t, tc.status, tc.body)
			r, err := c.Issue(ctx, "req_1", "k")
			var apiErr *client.Error
			if !errors.As(err, &apiErr) || r != nil {
				t.Fatalf("err = %v, result = %+v", err, r)
			}
			if apiErr.Status != tc.status || apiErr.Code != tc.code || apiErr.Message != tc.detail {
				t.Fatalf("%+v", apiErr)
			}
		})
	}
}

func TestErrorsReturnNil(t *testing.T) {
	ctx := context.Background()
	c, _ := serve(t, 200, `not json`)
	if d, err := c.UploadDocument(ctx, nil, "k"); err == nil || d != nil {
		t.Fatalf("decode error: %v %+v", err, d)
	}
	if b, err := c.Artifact(ctx, "r", "final.pdf"); err != nil || string(b) != "not json" {
		t.Fatalf("%v %q", err, b)
	}
}

func TestNetworkError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	c := client.New(srv.URL, "k")
	srv.Close()
	r, err := c.GetSigningRequest(context.Background(), "req_1")
	var apiErr *client.Error
	if err == nil || errors.As(err, &apiErr) || r != nil {
		t.Fatalf("err = %v, result = %+v", err, r)
	}
}

func TestPathEscaping(t *testing.T) {
	ctx := context.Background()
	c, got := serve(t, 200, `{}`)
	if _, err := c.GetSigningRequest(ctx, "a/b c?x"); err != nil || got.rawPath != "/v1/signing-requests/a%2Fb%20c%3Fx" {
		t.Fatalf("%v %q", err, got.rawPath)
	}
	if _, err := c.GetSigningRequest(ctx, ".."); err != nil || got.rawPath != "/v1/signing-requests/.." {
		t.Fatalf("%v %q", err, got.rawPath)
	}
	if _, err := c.CreateSession(ctx, "r/1", "s/2", client.CreateSession{}, "k"); err != nil || got.rawPath != "/v1/signing-requests/r%2F1/signers/s%2F2/sessions" {
		t.Fatalf("%v %q", err, got.rawPath)
	}
	if _, err := c.Artifact(ctx, "r", "../evidence.zip"); err != nil || got.rawPath != "/v1/signing-requests/r/artifacts/..%2Fevidence.zip" {
		t.Fatalf("%v %q", err, got.rawPath)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
