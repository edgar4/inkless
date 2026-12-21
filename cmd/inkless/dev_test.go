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
	c, err := loadConfig()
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
	if databaseURL() != c.db {
		t.Fatalf("apps commands must find the dev database: %s", databaseURL())
	}
	if err = os.WriteFile(env, []byte("INKLESS_API_KEY=stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = d.start(ctx, &c, s); err != nil {
		t.Fatal(err)
	}
	if k := must(fileKey(env)); k == "stale" || k == first {
		t.Fatalf("a stale key must be replaced, got %q", k)
	}
	c.key = "awskms:synthetic"
	if d.prepare(&c) == nil {
		t.Fatal("dev must refuse production configuration")
	}
}

func must(v string, err error) string {
	if err != nil {
		panic(err)
	}
	return v
}
