package ceremony

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
