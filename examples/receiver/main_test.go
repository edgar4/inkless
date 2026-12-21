package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/testenv"
)

func TestReceiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dbURL, drop, err := testenv.Database(ctx, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer drop()
	env, err := testenv.Start(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	var r *receiver
	hooks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { r.ServeHTTP(w, req) }))
	defer hooks.Close()
	creds, err := env.Service.CreateApplication(ctx, &service.ApplicationSettings{
		Name: "Synthetic", AllowedOrigins: []string{"https://app.example.test"}, WebhookURL: hooks.URL + "/webhooks",
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	api := client.New(env.URL, creds.APIKey)
	if r, err = open(filepath.Join(dir, "r.db"), api, []string{creds.WebhookSecret}, filepath.Join(dir, "signed")); err != nil {
		t.Fatal(err)
	}
	pdf, err := os.ReadFile("../../cmd/inkless/sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	req, err := api.StartSigning(ctx, pdf, client.CreateSigningRequest{
		Signers: []client.SignerInput{{Ref: "tenant", Name: "Sam Sample", Email: "sam@example.test"}},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := api.CreateSession(ctx, req.ID, "tenant", client.CreateSession{
		Assertion: client.Assertion{Subject: "user-1", Email: "sam@example.test", Method: "password", AuthenticatedAt: time.Now()},
		ReturnURL: "https://app.example.test/done",
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	b := testenv.NewBrowser(env.URL)
	if _, err = b.Ready(sess.URL, env.Mailer, "sam@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Sign(); err != nil {
		t.Fatal(err)
	}
	state := func() (s string, seq int64) {
		_ = r.db.QueryRowContext(ctx, `SELECT state, sequence FROM requests WHERE id = ?`, req.ID).Scan(&s, &seq)
		return s, seq
	}
	for s, _ := state(); s != client.StateCompleted; s, _ = state() {
		if ctx.Err() != nil {
			t.Fatalf("webhooks never completed the request: %q", s)
		}
		time.Sleep(50 * time.Millisecond)
	}

	_, seq := state()
	stale := *req
	stale.State, stale.Sequence = client.StateIssued, 1
	if err = r.save(ctx, &stale); err != nil {
		t.Fatal(err)
	}
	if s, got := state(); s != client.StateCompleted || got != seq {
		t.Fatalf("a late event rewound the request to %s/%d", s, got)
	}

	bad := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader([]byte(`{}`)))
	bad.Header.Set("webhook-id", "x")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, bad)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned webhook: %d", rec.Code)
	}

	if _, err = r.db.ExecContext(ctx, `DELETE FROM requests`); err != nil {
		t.Fatal(err)
	}
	if err = r.catchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if s, got := state(); s != client.StateCompleted || got != seq {
		t.Fatalf("catch up restored %s/%d, want completed/%d", s, got, seq)
	}
	for range 2 {
		if err = r.saveFiles(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"final.pdf", "evidence.zip"} {
		if info, serr := os.Stat(filepath.Join(dir, "signed", req.ID, name)); serr != nil || info.Size() == 0 {
			t.Fatalf("%s: %v", name, serr)
		}
	}
}
