package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestConfig(t *testing.T) {
	prod := func(over map[string]string) map[string]string {
		env := map[string]string{
			"INKLESS_SIGNING_KEY": "file:k", "INKLESS_SMTP_URL": "smtp://x", "INKLESS_TSA_URL": "https://tsa.example.com",
			"INKLESS_PUBLIC_URL": "https://sign.example.com/",
		}
		for k, v := range over {
			env[k] = v
		}
		return env
	}
	for _, tc := range []struct {
		dev        bool
		env        map[string]string
		public     string
		addr       string
		errContain string
	}{
		{dev: true, public: "http://127.0.0.1:8080", addr: "127.0.0.1:8080"},
		{dev: true, env: map[string]string{"INKLESS_PUBLIC_URL": "http://localhost:3000"}, public: "http://localhost:3000", addr: "127.0.0.1:8080"},
		{dev: true, env: map[string]string{"INKLESS_ADDR": ":8080"}, public: "http://localhost:8080", addr: ":8080"},
		{dev: true, env: map[string]string{"INKLESS_ADDR": "localhost:9000"}, public: "http://localhost:9000"},
		{dev: true, env: map[string]string{"INKLESS_PUBLIC_URL": "https://sign.example.com"}, errContain: "development only"},
		{dev: true, env: map[string]string{"INKLESS_PUBLIC_URL": "ftp://localhost:8080"}, errContain: "http(s)"},
		{dev: true, env: map[string]string{"INKLESS_PUBLIC_URL": "//localhost:8080"}, errContain: "http(s)"},
		{dev: true, env: map[string]string{"INKLESS_SIGNING_KEY": "file:k"}, errContain: "development only"},
		{dev: true, env: map[string]string{"INKLESS_WEBHOOK_PRIVATE": "maybe"}, errContain: "INKLESS_WEBHOOK_PRIVATE"},
		{dev: true, env: map[string]string{"INKLESS_TRUST_PROXY": "maybe"}, errContain: "INKLESS_TRUST_PROXY"},
		{dev: true, env: map[string]string{"INKLESS_KMS_KEY": "k"}, errContain: "INKLESS_SIGNING_KEY=awskms:k"},
		{errContain: "INKLESS_PUBLIC_URL, INKLESS_SIGNING_KEY, INKLESS_SMTP_URL, INKLESS_TSA_URL; for local development run inkless dev"},
		{env: map[string]string{"INKLESS_PUBLIC_URL": "https://sign.example.com"}, errContain: "INKLESS_SIGNING_KEY"},
		{env: prod(map[string]string{"INKLESS_SMTP_URL": ""}), errContain: "INKLESS_SMTP_URL"},
		{env: prod(map[string]string{"INKLESS_TSA_URL": "http://tsa.example.com"}), errContain: "INKLESS_TSA_URL must be an https URL"},
		{env: prod(map[string]string{"INKLESS_PUBLIC_URL": "http://localhost:8080"}), errContain: "INKLESS_PUBLIC_URL must be an https URL"},
		{env: prod(nil), public: "https://sign.example.com", addr: ":8080"},
	} {
		for _, k := range []string{"INKLESS_TRUST_PROXY", "INKLESS_WEBHOOK_PRIVATE", "INKLESS_ADDR", "INKLESS_PUBLIC_URL", "INKLESS_KMS_KEY", "INKLESS_SIGNING_KEY", "INKLESS_SMTP_URL", "INKLESS_TSA_URL"} {
			t.Setenv(k, tc.env[k])
		}
		c, err := loadConfig(tc.dev)
		switch {
		case tc.errContain != "":
			if err == nil || !strings.Contains(err.Error(), tc.errContain) {
				t.Errorf("dev=%v %v: err %v, want %q", tc.dev, tc.env, err, tc.errContain)
			}
		case err != nil:
			t.Errorf("dev=%v %v: %v", tc.dev, tc.env, err)
		case c.public != tc.public || (tc.addr != "" && c.addr != tc.addr):
			t.Errorf("dev=%v %v: public %q addr %q", tc.dev, tc.env, c.public, c.addr)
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
		t.Fatalf("invalid color accepted: %d %s", code, out.String())
	}
}

func TestVersion(t *testing.T) {
	if out := cli(t, "version"); strings.TrimSpace(out) != version {
		t.Fatalf("version printed %q", out)
	}
}

func TestHealthcheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INKLESS_ADDR", ":"+u.Port())
	cli(t, "healthcheck")
	srv.Close()
	var out strings.Builder
	if code := run([]string{"healthcheck"}, &out, &out); code != 1 {
		t.Fatalf("closed server: exit %d", code)
	}
}

func TestUnknownSubcommandFlags(t *testing.T) {
	var out strings.Builder
	for _, args := range [][]string{
		{"keys", "root", "-out", "x", "-kid", "y"},
		{"apps", "list", "-name", "x"},
		{"apps", "rotate-key", "-overlap", "1h", "id"},
		{"keys", "trust", "-bogus"},
	} {
		if code := run(args, &out, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
