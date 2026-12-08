package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edgar4/inkless/storage"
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
	for addr, refused := range map[string][2]bool{
		"127.0.0.1:80":          {true, true},
		"[::1]:80":              {true, true},
		"169.254.169.254:80":    {true, true},
		"[fd00:ec2::254]:80":    {true, true},
		"0.0.0.0:80":            {true, true},
		"224.0.0.1:80":          {true, true},
		"[::ffff:127.0.0.1]:80": {true, true},
		"10.0.0.5:443":          {true, false},
		"172.16.1.1:443":        {true, false},
		"192.168.1.1:443":       {true, false},
		"100.64.0.1:443":        {true, false},
		"[fd12::1]:443":         {true, false},
		"93.184.216.34:443":     {false, false},
	} {
		for i, private := range []bool{false, true} {
			if got := refuseInternal(private)("tcp", addr, nil) != nil; got != refused[i] {
				t.Errorf("%s private=%v: refused %v, want %v", addr, private, got, refused[i])
			}
		}
	}
}

func TestWebhookClientGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	for _, dev := range []bool{true, false} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, http.NoBody)
		resp, err := webhookClient(&http.Client{Timeout: time.Second}, dev, true).Do(req)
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

type limitsTx struct {
	storage.Tx
	stored []byte
}

func (x limitsTx) Setting(context.Context, string) ([]byte, error) { return x.stored, nil }

func TestSignerLimitsReset(t *testing.T) {
	last := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	stored, _ := json.Marshal(signerLimits{Sessions: 10, Sends: 10, Fails: 10, Last: last})
	for at, kept := range map[time.Time]bool{last.Add(23 * time.Hour): true, last.Add(24 * time.Hour): false} {
		l, err := loadLimits(context.Background(), limitsTx{stored: stored}, "req", "s1", at)
		if err != nil || (l.Fails == 10) != kept || (l.Sessions == 10) != kept {
			t.Errorf("at %v: %+v %v, kept %v", at.Sub(last), l, err, kept)
		}
	}
}
