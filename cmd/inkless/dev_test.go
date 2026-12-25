package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/service"
)

func TestDev(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("INKLESS_SIGNING_KEY", "")
	t.Setenv("INKLESS_PUBLIC_URL", "")
	t.Setenv("INKLESS_ADDR", "")
	t.Setenv("INKLESS_DATABASE_URL", "")
	t.Setenv("INKLESS_BLOB_URL", "")
	ctx := context.Background()
	c, err := loadConfig(true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	d := &devMode{origins: []string{"http://localhost:3000"}, webhook: "http://localhost:3000/webhooks", out: &out}
	if err = d.prepare(&c); err != nil {
		t.Fatal(err)
	}
	if ig, rerr := os.ReadFile(filepath.Join(devDir, ".gitignore")); rerr != nil || string(ig) != "*\n" {
		t.Fatalf(".gitignore: %q %v", ig, rerr)
	}
	t.Setenv("INKLESS_DATABASE_URL", c.db)
	st := mustStore(t)
	blobs, err := blob.Open(ctx, c.blobs)
	if err != nil {
		t.Fatal(err)
	}
	s := service.New(st, service.Config{BaseURL: c.public, Blobs: blobs, Secret: []byte("synthetic")})
	if err = d.start(ctx, &c, s); err != nil {
		t.Fatal(err)
	}
	env := client.DevEnvFile
	first := must(fileKey(env))
	if !strings.Contains(out.String(), c.public+"/i/") || !strings.Contains(out.String(), first) {
		t.Fatalf("output: %s", out.String())
	}
	if info, serr := os.Stat(env); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("dev.env: %v %v", info, serr)
	}
	if err = d.start(ctx, &c, s); err != nil {
		t.Fatal(err)
	}
	if must(fileKey(env)) != first {
		t.Fatal("a restart must keep the key")
	}
	t.Setenv("INKLESS_API_URL", "")
	t.Setenv("INKLESS_API_KEY", "")
	if fc := client.FromEnv(); fc.APIKey != first || fc.BaseURL != c.public {
		t.Fatalf("FromEnv must read the dev settings: %+v", fc)
	}
	t.Setenv("INKLESS_API_KEY", "from-env")
	if fc := client.FromEnv(); fc.BaseURL != client.DefaultBaseURL {
		t.Fatalf("a key from the environment must not go to an address from the file: %+v", fc)
	}
	t.Setenv("INKLESS_API_KEY", "")
	if apps, aerr := s.Applications(ctx); aerr != nil || len(apps) != 1 || apps[0].WebhookURL != d.webhook {
		t.Fatalf("a restart must reuse the dev app: %+v %v", apps, aerr)
	}
	if client.Getenv("INKLESS_WEBHOOK_SECRET") == "" || client.Getenv("INKLESS_APP_ID") == "" {
		t.Fatal("dev.env must hold the webhook secret")
	}
	t.Setenv("INKLESS_DATABASE_URL", "")
	if db, blobs := storeURLs(); db != c.db || blobs != c.blobs {
		t.Fatalf("commands must find the dev database and documents: %s %s", db, blobs)
	}
	if db, blobs := gcStores(); db != c.db || blobs != c.blobs {
		t.Fatalf("blobs gc must find the dev database and documents: %s %s", db, blobs)
	}
	t.Setenv("INKLESS_BLOB_URL", "file:elsewhere")
	if db, _ := gcStores(); db != "" {
		t.Fatalf("blobs gc must not check other documents against the dev database: %s", db)
	}
	t.Setenv("INKLESS_BLOB_URL", "")
	t.Setenv("INKLESS_DATABASE_URL", c.db)
	if err = os.WriteFile(env, []byte("INKLESS_API_KEY=stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = d.start(ctx, &c, s); err != nil {
		t.Fatal(err)
	}
	if k := must(fileKey(env)); k == "stale" || k == first {
		t.Fatalf("a stale key must be replaced, got %q", k)
	}
}

func must(v string, err error) string {
	if err != nil {
		panic(err)
	}
	return v
}

func TestDoctor(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, v := range []string{"INKLESS_SIGNING_KEY", "INKLESS_PUBLIC_URL", "INKLESS_DATABASE_URL", "INKLESS_BLOB_URL", "INKLESS_SMTP_URL", "INKLESS_TSA_URL"} {
		t.Setenv(v, "")
	}
	t.Setenv("INKLESS_ADDR", "127.0.0.1:1")
	var out, errOut bytes.Buffer
	if code := run([]string{"doctor"}, &out, &errOut); code != 1 || !strings.Contains(out.String(), "fail  database") {
		t.Fatalf("doctor with no database: %d\n%s%s", code, out.String(), errOut.String())
	}
	if err := os.MkdirAll(devDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INKLESS_DATABASE_URL", "sqlite:"+filepath.Join(devDir, "dev.db"))
	out.Reset()
	if code := run([]string{"doctor"}, &out, &errOut); code != 0 {
		t.Fatalf("doctor in development: %d\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"ok    database", "ok    document store", "ok    document store write", "warn  signing keys", "warn  mail relay", "ok    webhook queue", "warn  public URL"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}
}
