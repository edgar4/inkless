// Package ceremony serves the hosted signing pages: open link, email code,
// review of the stored PDF, consent, sign or decline, return.
package ceremony

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/edgar4/inkless/internal/service"
)

//go:embed page.html
var pageHTML string

//go:embed style.css
var baseCSS string

//go:embed signature.js
var signatureJS string

const pageCSP = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; frame-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"

const formLimit = 16 << 10

var page = template.Must(template.New("page").Parse(pageHTML))

const cookieName = "inkless_ceremony"

// Options configures the ceremony pages.
type Options struct {
	// Secure marks the ceremony cookie Secure (HTTPS deployments).
	Secure bool
	// TrustProxy takes the client IP from the right-most X-Forwarded-For entry.
	TrustProxy bool
}

type ui struct {
	s    *service.Service
	opts Options
}

// Register adds the ceremony routes to mux.
func Register(mux *http.ServeMux, s *service.Service, opts Options) {
	u := &ui{s, opts}
	mux.HandleFunc("GET /handoff", func(w http.ResponseWriter, _ *http.Request) {
		u.render(w, http.StatusOK, view{Ceremony: &service.Ceremony{Locale: "en"}, T: texts("en"), Handoff: true})
	})
	mux.HandleFunc("POST /handoff", u.open)
	mux.HandleFunc("GET /s/{token}", u.start)
	mux.HandleFunc("POST /s/{token}", u.open)
	mux.HandleFunc("GET /i/{token}", u.start)
	mux.HandleFunc("POST /i/{token}", u.open)
	mux.HandleFunc("GET /c", u.show)
	mux.HandleFunc("GET /c/style.css", u.style)
	mux.HandleFunc("GET /c/logo", u.logo)
	mux.HandleFunc("GET /c/signature.js", func(w http.ResponseWriter, r *http.Request) {
		asset(w, r, "text/javascript; charset=utf-8", []byte(signatureJS))
	})
	mux.HandleFunc("GET /c/document.pdf", u.document)
	mux.HandleFunc("POST /c/code", u.code)
	mux.HandleFunc("POST /c/verify", u.verify)
	mux.HandleFunc("POST /c/sign", u.submit(false))
	mux.HandleFunc("POST /c/decline", u.submit(true))
}

// ip returns the client address. Behind a trusted proxy that is the
// right-most X-Forwarded-For entry, the hop the proxy itself added; earlier
// entries are client-controlled.
func (u *ui) ip(r *http.Request) string {
	if u.opts.TrustProxy {
		if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
			last := v[len(v)-1]
			if i := strings.LastIndexByte(last, ','); i >= 0 {
				last = last[i+1:]
			}
			if ip, err := netip.ParseAddr(strings.TrimSpace(last)); err == nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func secret(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (u *ui) start(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	peek := u.s.PeekLink
	if invite(r) {
		peek = u.s.PeekInvite
	}
	c, err := peek(r.Context(), tok)
	if err != nil {
		u.fail(w, r, "en", err)
		return
	}
	u.render(w, http.StatusOK, view{Ceremony: c, T: texts(c.Locale), Action: r.URL.Path, LinkNonce: u.s.LinkNonce(tok)})
}

func (u *ui) open(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, formLimit)
	tok := r.PathValue("token")
	if tok == "" {
		tok = r.PostFormValue("token")
	}
	if !hmac.Equal([]byte(r.PostFormValue("nonce")), []byte(u.s.LinkNonce(tok))) {
		u.fail(w, r, "en", &service.Error{Status: 403, Code: "bad_nonce"})
		return
	}
	openFn := u.s.OpenSession
	if invite(r) {
		openFn = u.s.OpenInvite
	}
	sec, err := openFn(r.Context(), tok, u.ip(r), r.UserAgent())
	if err != nil {
		u.fail(w, r, "en", err)
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the HTTPS deployment option; HttpOnly and SameSite are set
		Name: cookieName, Value: sec, Path: "/c", MaxAge: int(service.CeremonyTTL.Seconds()),
		HttpOnly: true, Secure: u.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	if r.URL.Path == "/handoff" || invite(r) {
		if c, err := u.s.Ceremony(r.Context(), sec); err == nil && c.Open && c.Challenge == "none" {
			if err := u.s.SendCode(r.Context(), sec); err != nil {
				_ = u.s.Report(r.Context(), r.Pattern, err)
			}
		}
	}
	http.Redirect(w, r, "/c", http.StatusSeeOther)
}

func invite(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/i/") }

func (u *ui) branding(r *http.Request) *service.Branding {
	if id := r.URL.Query().Get("app"); id != "" {
		if b, err := u.s.Branding(r.Context(), id); err == nil {
			return b
		}
	}
	return &service.Branding{}
}

// asset serves b with an ETag, so a browser that already has it gets a 304
// instead of the bytes on each page of the ceremony.
func asset(w http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	sum := sha256.Sum256(b)
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}

func (u *ui) style(w http.ResponseWriter, r *http.Request) {
	asset(w, r, "text/css; charset=utf-8", []byte(themeCSS(u.branding(r))+baseCSS))
}

func (u *ui) logo(w http.ResponseWriter, r *http.Request) {
	b := u.branding(r).Theme.Logo
	ct := service.LogoType(b)
	if ct == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	asset(w, r, ct, b)
}

func themeCSS(b *service.Branding) string {
	c := service.ThemeColors(b.BrandColor, &b.Theme)
	onBrand := "#ffffff"
	if service.Contrast(c.Brand, onBrand) < service.Contrast(c.Brand, "#111111") {
		onBrand = "#111111"
	}
	font := `system-ui, -apple-system, "Segoe UI", sans-serif`
	if fs := b.Theme.FontFamilies(); len(fs) > 0 {
		font = `"` + strings.Join(fs, `", "`) + `", ` + font
	}
	return fmt.Sprintf(":root { --brand: %s; --on-brand: %s; --bg: %s; --surface: %s; --text: %s; --radius: %dpx; --font: %s; }\n",
		c.Brand, onBrand, c.Background, c.Surface, c.Text, b.Theme.RadiusOrDefault(), font)
}

type view struct {
	*service.Ceremony
	T       map[string]string
	Message string
	// Action and LinkNonce are set on the page that asks before consuming a
	// signing link.
	Action, LinkNonce string
	Handoff           bool
}

func (u *ui) show(w http.ResponseWriter, r *http.Request) {
	c, err := u.s.Ceremony(r.Context(), secret(r))
	if err != nil {
		u.fail(w, r, "en", err)
		return
	}
	u.render(w, http.StatusOK, view{Ceremony: c, T: texts(c.Locale)})
}

func (u *ui) render(w http.ResponseWriter, status int, v view) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", pageCSP)
	w.WriteHeader(status)
	_ = page.Execute(w, v) //nolint:gosec // G705: html/template escapes every field
}

func (u *ui) fail(w http.ResponseWriter, r *http.Request, locale string, err error) {
	e := u.s.Report(r.Context(), r.Pattern, err)
	tr := texts(locale)
	u.render(w, e.Status, view{Ceremony: &service.Ceremony{Locale: locale}, T: tr, Message: message(tr, e)})
}

func message(tr map[string]string, e *service.Error) string {
	if msg := tr["msg_"+e.Code]; msg != "" {
		return msg
	}
	return tr["msg_error"]
}

func (u *ui) document(w http.ResponseWriter, r *http.Request) {
	dest := r.Header.Get("Sec-Fetch-Dest")
	b, err := u.s.Document(r.Context(), secret(r), u.ip(r), r.UserAgent(), dest == "" || dest == "document")
	if err != nil {
		e := u.s.Report(r.Context(), r.Pattern, err)
		http.Error(w, http.StatusText(e.Status), e.Status)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Disposition", `inline; filename="document.pdf"`)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'self'")
	_, _ = w.Write(b) //nolint:gosec // G705: b is the stored PDF served as application/pdf with nosniff
}

// form loads the ceremony and checks the form nonce (CSRF protection).
func (u *ui) form(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, formLimit)
	c, err := u.s.Ceremony(r.Context(), secret(r))
	if err != nil {
		u.fail(w, r, "en", err)
		return false
	}
	if !hmac.Equal([]byte(r.PostFormValue("nonce")), []byte(c.Nonce)) {
		u.fail(w, r, c.Locale, &service.Error{Status: 403, Code: "bad_nonce"})
		return false
	}
	return true
}

func (u *ui) after(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		http.Redirect(w, r, "/c", http.StatusSeeOther)
		return
	}
	c, cerr := u.s.Ceremony(r.Context(), secret(r))
	if cerr != nil {
		u.fail(w, r, "en", err)
		return
	}
	e, tr := u.s.Report(r.Context(), r.Pattern, err), texts(c.Locale)
	msg := message(tr, e)
	switch e.Code {
	case "invalid_request":
		if r.Pattern == "POST /c/decline" {
			msg = tr["msg_reason_long"]
		}
	case "code_locked", "code_expired":
		msg = ""
	case "code_incorrect":
		if c.Challenge != "pending" {
			msg = ""
		}
	case "too_many_codes":
		if c.CodeSendsLeft == 0 && c.Challenge != "pending" {
			msg = ""
		}
	}

	u.render(w, e.Status, view{Ceremony: c, T: tr, Message: msg})
}

func (u *ui) code(w http.ResponseWriter, r *http.Request) {
	if u.form(w, r) {
		u.after(w, r, u.s.SendCode(r.Context(), secret(r)))
	}
}

func (u *ui) verify(w http.ResponseWriter, r *http.Request) {
	if u.form(w, r) {
		u.after(w, r, u.s.VerifyCode(r.Context(), secret(r), r.PostFormValue("code")))
	}
}

func (u *ui) submit(decline bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
		if err := r.ParseForm(); err != nil {
			u.after(w, r, &service.Error{Status: http.StatusBadRequest, Code: "invalid_form"})
			return
		}
		err := u.s.Submit(r.Context(), secret(r), &service.Submission{
			Nonce:          r.PostFormValue("nonce"),
			Decline:        decline,
			Drawing:        r.PostFormValue("drawing"),
			Consent:        r.PostFormValue("consent") == "yes",
			DocumentSHA256: r.PostFormValue("document_sha256"),
			Reason:         strings.TrimSpace(r.PostFormValue("reason")),
			IP:             u.ip(r),
			UserAgent:      r.UserAgent(),
		})
		if err != nil {
			u.after(w, r, err)
			return
		}
		http.Redirect(w, r, "/c", http.StatusSeeOther)
	}
}
