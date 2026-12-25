package ceremony

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/edgar4/inkless/client"
	"github.com/edgar4/inkless/internal/service"
)

func TestIP(t *testing.T) {
	cases := []struct {
		name  string
		trust bool
		xff   []string
		want  string
	}{
		{"direct", false, nil, "192.0.2.10"},
		{"header ignored without trusted proxy", false, []string{"203.0.113.9"}, "192.0.2.10"},
		{"right-most entry", true, []string{"198.51.100.1, 203.0.113.9"}, "203.0.113.9"},
		{"spoofed left entries ignored", true, []string{"1.1.1.1, 2.2.2.2, 203.0.113.9"}, "203.0.113.9"},
		{"last header line", true, []string{"1.1.1.1", "203.0.113.9"}, "203.0.113.9"},
		{"ipv6", true, []string{"2001:db8::1"}, "2001:db8::1"},
		{"invalid falls back", true, []string{"not-an-ip"}, "192.0.2.10"},
		{"empty falls back", true, []string{""}, "192.0.2.10"},
		{"no header", true, nil, "192.0.2.10"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/c", http.NoBody)
			r.RemoteAddr = "192.0.2.10:4321"
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := (&ui{opts: Options{TrustProxy: tc.trust}}).ip(r); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSigningGuidance(t *testing.T) {
	for _, locale := range []string{"en", "pt-PT"} {
		t.Run(locale, func(t *testing.T) {
			tr := texts(locale)
			c := &service.Ceremony{RequestID: "request", Locale: locale, Open: true}
			check := func(want, unwanted string) {
				t.Helper()
				var body strings.Builder
				if err := page.Execute(&body, view{Ceremony: c, T: tr}); err != nil {
					t.Fatal(err)
				}
				if tr[want] == "" || !strings.Contains(body.String(), tr[want]) || strings.Contains(body.String(), tr[unwanted]) {
					t.Fatalf("expected %s without %s: %s", want, unwanted, body.String())
				}
			}
			c.Challenge = "expired"
			check("msg_too_many_codes", "code_resend")
			c.CodeSendsLeft = 1
			check("code_resend", "msg_too_many_codes")
			c.Challenge = "pending"
			c.AttemptsLeft = 1
			check("one_try", "attempts_left")
			c.Challenge = "passed"
			c.Pages = 1
			c.DocumentSHA256 = strings.Repeat("a", 64)
			var review strings.Builder
			if err := page.Execute(&review, view{Ceremony: c, T: tr}); err != nil {
				t.Fatal(err)
			}
			_, details, found := strings.Cut(review.String(), "<details>\n      <summary>"+tr["document_details"]+"</summary>")
			content, _, closed := strings.Cut(details, "</details>")
			if !found || !closed || !strings.Contains(content, c.DocumentSHA256) {
				t.Fatal("expected the fingerprint inside collapsed document details")
			}
			check("print", "print_fields")
			check("one_page", "review_again")
			c.AppReview = true
			c.Fields = []client.SignatureField{{Page: 1}}
			check("print_fields", "print")
			check("review_again", "review_help")
			c.Outcome = "declined"
			check("done_declined", "done_signed")
		})
	}
}

func TestTheme(t *testing.T) {
	css := themeCSS(&service.Branding{})
	for _, want := range []string{"--brand: #1f4e79", "--on-brand: #ffffff", "--bg: #f4f5f7", "--radius: 8px", "--font: system-ui"} {
		if !strings.Contains(css, want) {
			t.Errorf("default theme lacks %q: %s", want, css)
		}
	}
	radius := 0
	css = themeCSS(&service.Branding{BrandColor: "#f5c400", Theme: service.Theme{Font: "Source Sans 3, Inter", Radius: &radius}})
	for _, want := range []string{"--on-brand: #111111", "--radius: 0px", `--font: "Source Sans 3", "Inter", system-ui`} {
		if !strings.Contains(css, want) {
			t.Errorf("custom theme lacks %q: %s", want, css)
		}
	}

	render := func(b service.Branding) string {
		t.Helper()
		var body strings.Builder
		if err := page.Execute(&body, view{Ceremony: &service.Ceremony{Branding: b, Locale: "en"}, T: texts("en")}); err != nil {
			t.Fatal(err)
		}
		return body.String()
	}
	plain := render(service.Branding{})
	if !strings.Contains(plain, `href="/c/style.css"`) || !strings.Contains(plain, "Secured by") || strings.Contains(plain, "<img") {
		t.Fatalf("default page: %s", plain)
	}
	branded := render(service.Branding{AppID: "app_1", AppName: "Acme", Theme: service.Theme{Logo: []byte("<svg/>"), HidePoweredBy: true}})
	for _, want := range []string{`href="/c/style.css?app=app_1"`, `<img src="/c/logo?app=app_1" alt="Acme">`} {
		if !strings.Contains(branded, want) {
			t.Errorf("branded page lacks %q", want)
		}
	}
	if strings.Contains(branded, "Secured by") || strings.Contains(branded, "Inkless") {
		t.Errorf("branded page mentions Inkless: %s", branded)
	}
}

func TestAssetRevalidates(t *testing.T) {
	get := func(etag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/c/signature.js", http.NoBody)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		asset(w, r, "text/javascript; charset=utf-8", []byte(signatureJS))
		return w
	}
	first := get("")
	etag := first.Header().Get("ETag")
	if first.Code != http.StatusOK || etag == "" || first.Body.Len() == 0 {
		t.Fatalf("first: %d %q", first.Code, etag)
	}
	if again := get(etag); again.Code != http.StatusNotModified || again.Body.Len() != 0 {
		t.Fatalf("revalidation: %d with %d bytes", again.Code, again.Body.Len())
	}
}
