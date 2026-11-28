package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	for _, tc := range []struct {
		env        map[string]string
		public     string
		dev        bool
		errContain string
	}{
		{env: nil, public: "http://localhost:8080", dev: true},
		{env: map[string]string{"INKLESS_ADDR": "127.0.0.1:9000"}, public: "http://127.0.0.1:9000", dev: true},
		{env: map[string]string{"INKLESS_PUBLIC_URL": "https://sign.example.com"}, errContain: "INKLESS_KMS_KEY"},
		{env: map[string]string{"INKLESS_KMS_KEY": "k", "INKLESS_PUBLIC_URL": "http://localhost:8080"}, errContain: "INKLESS_SMTP_URL"},
		{env: map[string]string{
			"INKLESS_KMS_KEY": "k", "INKLESS_SMTP_URL": "smtp://x", "INKLESS_TSA_URL": "https://tsa.example.com",
			"INKLESS_PUBLIC_URL": "http://sign.example.com",
		}, errContain: "https"},
		{env: map[string]string{
			"INKLESS_KMS_KEY": "k", "INKLESS_SMTP_URL": "smtp://x", "INKLESS_TSA_URL": "https://tsa.example.com",
			"INKLESS_PUBLIC_URL": "https://sign.example.com/",
		}, public: "https://sign.example.com"},
	} {
		for _, k := range []string{"INKLESS_ADDR", "INKLESS_PUBLIC_URL", "INKLESS_KMS_KEY", "INKLESS_SMTP_URL", "INKLESS_TSA_URL"} {
			t.Setenv(k, tc.env[k])
		}
		c, err := loadConfig()
		switch {
		case tc.errContain != "":
			if err == nil || !strings.Contains(err.Error(), tc.errContain) {
				t.Errorf("%v: err %v, want %q", tc.env, err, tc.errContain)
			}
		case err != nil:
			t.Errorf("%v: %v", tc.env, err)
		case c.public != tc.public || c.dev() != tc.dev:
			t.Errorf("%v: public %q dev %v", tc.env, c.public, c.dev())
		}
	}
}

func TestApps(t *testing.T) {
	database(t)
	var created map[string]string
	if err := json.Unmarshal([]byte(cli(t, "apps", "create", "-name", "Synthetic", "-origin", "https://app.example.test")), &created); err != nil {
		t.Fatal(err)
	}
	id := created["application_id"]
	if id == "" || created["api_key"] == "" || created["webhook_secret"] == "" {
		t.Fatalf("create: %v", created)
	}
	cli(t, "apps", "update", "-webhook-url", "https://app.example.test/hooks", id)
	if out := cli(t, "apps", "list"); !strings.Contains(out, id+"\tSynthetic\thttps://app.example.test/hooks\thttps://app.example.test") {
		t.Fatalf("list: %q", out)
	}
	if out := cli(t, "apps", "rotate-key", id); !strings.Contains(out, `"api_key"`) || strings.Contains(out, created["api_key"]) {
		t.Fatalf("rotate-key: %s", out)
	}
	if out := cli(t, "apps", "rotate-secret", "-overlap", "1h", id); !strings.Contains(out, `"webhook_secret"`) {
		t.Fatalf("rotate-secret: %s", out)
	}
	var out strings.Builder
	if code := run([]string{"apps", "update", "-color", "red", id}, &out, &out); code != 1 {
		t.Fatalf("invalid colour accepted: %d %s", code, out.String())
	}
}
