package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	var b backoff
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	if b.wait("a", now) {
		t.Fatal("unknown key waits")
	}
	b.fail("a", now)
	if !b.wait("a", now.Add(backoffBase-time.Second)) || b.wait("a", now.Add(backoffBase)) {
		t.Fatal("first failure must delay by the base")
	}
	for range 30 {
		b.fail("a", now)
	}
	if !b.wait("a", now.Add(backoffMax-time.Second)) || b.wait("a", now.Add(backoffMax)) {
		t.Fatal("delay must be capped")
	}
	if b.wait("other", now) {
		t.Fatal("keys are independent")
	}
	b.ok("a")
	if b.wait("a", now) {
		t.Fatal("success must clear the delay")
	}
}

func TestRefuseInternal(t *testing.T) {
	for addr, refused := range map[string]bool{
		"127.0.0.1:80":          true,
		"[::1]:80":              true,
		"169.254.169.254:80":    true,
		"0.0.0.0:80":            true,
		"224.0.0.1:80":          true,
		"[::ffff:127.0.0.1]:80": true,
		"93.184.216.34:443":     false,
		"10.0.0.5:443":          false,
	} {
		if got := refuseInternal("tcp", addr, nil) != nil; got != refused {
			t.Errorf("%s: refused %v, want %v", addr, got, refused)
		}
	}
}

func TestWebhookClientGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	for _, dev := range []bool{true, false} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
		resp, err := webhookClient(&http.Client{Timeout: time.Second}, dev).Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != dev {
			t.Errorf("development=%v: err %v", dev, err)
		}
		if err != nil && transportClass(err) != "address not allowed" {
			t.Errorf("class %q", transportClass(err))
		}
	}
}

func TestTransportClass(t *testing.T) {
	for want, err := range map[string]error{
		"timeout":           context.DeadlineExceeded,
		"canceled":          context.Canceled,
		"connection failed": errors.New("dial tcp 10.0.0.1:443: refused"),
	} {
		if got := transportClass(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}
