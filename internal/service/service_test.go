package service_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/blob"
	_ "github.com/edgar4/inkless/blob/disk"
	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/testenv"
	"github.com/edgar4/inkless/storage"
)

type flakyMailer struct{ fail bool }

func (m *flakyMailer) Send(context.Context, mail.Message) error {
	if m.fail {
		return errors.New("synthetic outage")
	}
	return nil
}

func newService(t *testing.T, mailer mail.Mailer) (*service.Service, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	url, drop, err := testenv.Database(ctx, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(drop)
	st, err := storage.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	blobs, err := blob.Open(ctx, "file:"+t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	s := service.New(st, service.Config{
		BaseURL: "https://sign.example.test", Blobs: blobs, Secret: []byte("synthetic"), Mailer: mailer,
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	return s, &logs
}

func TestAsError(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"service error", &service.Error{Status: 418, Code: "teapot"}, 418, "teapot"},
		{"not found", storage.ErrNotFound, 404, "not_found"},
		{"wrapped not found", errors.Join(errors.New("ctx"), storage.ErrNotFound), 404, "not_found"},
		{"other", errors.New("pq: password authentication failed for user admin"), 500, "internal"},
		{"nil", nil, 500, "internal"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := service.AsError(tc.err)
			if e.Status != tc.status || e.Code != tc.code {
				t.Fatalf("%d %s", e.Status, e.Code)
			}
			if tc.status == 500 && strings.Contains(e.Message, "password") {
				t.Fatal("internal detail leaked")
			}
		})
	}
}

func TestReport(t *testing.T) {
	s, logs := newService(t, &flakyMailer{})
	ctx := service.WithRequestID(context.Background(), "req-1")
	if e := s.Report(ctx, "GET /x", &service.Error{Status: 404, Code: "not_found"}); e.Status != 404 || logs.Len() != 0 {
		t.Fatalf("deliberate errors are not logged: %q", logs)
	}
	if e := s.Report(ctx, "GET /x", errors.New("boom")); e.Code != "internal" {
		t.Fatal(e)
	}
	for _, want := range []string{"request_id=req-1", `route="GET /x"`, "boom"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q: %s", want, logs)
		}
	}
}

func TestIdempotencyEnd(t *testing.T) {
	for _, tc := range []struct {
		status   int
		released bool
	}{{201, false}, {422, false}, {409, true}, {500, true}} {
		s, _ := newService(t, &flakyMailer{})
		creds, err := s.CreateApplication(context.Background(), &service.ApplicationSettings{Name: "Synthetic"})
		if err != nil {
			t.Fatal(err)
		}
		gone, cancel := context.WithCancel(context.Background())
		if _, err = s.IdempotencyBegin(gone, creds.ApplicationID, "k", []byte("h")); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err = s.IdempotencyEnd(gone, creds.ApplicationID, "k", tc.status, []byte("{}")); err != nil {
			t.Fatalf("%d: a disconnected client must not leave the key in progress: %v", tc.status, err)
		}
		stored, err := s.IdempotencyBegin(context.Background(), creds.ApplicationID, "k", []byte("h"))
		if tc.released && (err != nil || stored != nil) {
			t.Errorf("%d: key not released: %v %v", tc.status, stored, err)
		}
		if !tc.released && (err != nil || stored == nil || stored.Status != tc.status) {
			t.Errorf("%d: response not stored: %v %v", tc.status, stored, err)
		}
	}
}

func TestIdempotencyStaleKey(t *testing.T) {
	s, _ := newService(t, &flakyMailer{})
	ctx := context.Background()
	creds, err := s.CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.Now = func() time.Time { return now }
	if _, err = s.IdempotencyBegin(ctx, creds.ApplicationID, "k", []byte("h")); err != nil {
		t.Fatal(err)
	}
	var se *service.Error
	if _, err = s.IdempotencyBegin(ctx, creds.ApplicationID, "k", []byte("h")); !errors.As(err, &se) || se.Code != "idempotency_in_progress" {
		t.Fatalf("retry while in progress: %v", err)
	}
	now = now.Add(6 * time.Minute)
	if stored, serr := s.IdempotencyBegin(ctx, creds.ApplicationID, "k", []byte("h")); serr != nil || stored != nil {
		t.Fatalf("a key left in progress by a crash must be taken over: %v %v", stored, serr)
	}
	if _, err = s.IdempotencyBegin(ctx, creds.ApplicationID, "k", []byte("h")); !errors.As(err, &se) || se.Code != "idempotency_in_progress" {
		t.Fatalf("retry after takeover: %v", err)
	}
}

func TestSendCodeRefundsFailedMail(t *testing.T) {
	ctx := context.Background()
	mailer := &flakyMailer{fail: true}
	s, _ := newService(t, mailer)
	creds, err := s.CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic", AllowedOrigins: []string{"https://app.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	pdf := fixture.SyntheticPDF("Synthetic")
	doc, err := s.CreateDocument(ctx, creds.ApplicationID, pdf, nil, sha(pdf))
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.CreateRequest(ctx, creds.ApplicationID, &client.CreateSigningRequest{
		DocumentID: doc.ID, Routing: "parallel", ExpiresAt: time.Now().Add(time.Hour),
		Signers: []client.SignerInput{{Ref: "s1", Name: "Signer", Email: "s1@example.test", Order: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Issue(ctx, creds.ApplicationID, r.ID); err != nil {
		t.Fatal(err)
	}
	assertion := []byte(`{"subject":"u","email":"s1@example.test","method":"password","authenticated_at":"` + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) + `"}`)
	link, err := s.CreateSession(ctx, creds.ApplicationID, r.ID, "s1", assertion, "https://app.example.test/done")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := s.OpenSession(ctx, link.URL[strings.LastIndex(link.URL, "/")+1:], "192.0.2.1", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SendCode(ctx, secret); err == nil {
		t.Fatal("mail failure must surface")
	}
	c, err := s.Ceremony(ctx, secret)
	if err != nil || c.CodeSendsLeft != service.CodeSends {
		t.Fatalf("sends left %d, err %v: a failed mail must not consume a send", c.CodeSendsLeft, err)
	}
	mailer.fail = false
	if err = s.SendCode(ctx, secret); err != nil {
		t.Fatal(err)
	}
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
