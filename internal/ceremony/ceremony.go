// Package ceremony serves the hosted signing pages: open link, email code,
// review of the stored PDF, consent, sign or decline, return.
package ceremony

import (
	"crypto/hmac"
	_ "embed"
	"html/template"
	"net"
	"net/http"
	"strings"

	"github.com/edgar4/inkless/internal/service"
)

//go:embed page.html
var pageHTML string

var page = template.Must(template.New("page").Parse(pageHTML))

const cookieName = "inkless_ceremony"

type Options struct {
	// Secure marks the ceremony cookie Secure (HTTPS deployments).
	Secure bool
	// TrustProxy takes the client IP from the first X-Forwarded-For entry.
	TrustProxy bool
}

type ui struct {
	s    *service.Service
	opts Options
}

func Register(mux *http.ServeMux, s *service.Service, opts Options) {
	u := &ui{s, opts}
	mux.HandleFunc("GET /s/{token}", u.open)
	mux.HandleFunc("GET /c", u.show)
	mux.HandleFunc("GET /c/document.pdf", u.document)
	mux.HandleFunc("POST /c/code", u.code)
	mux.HandleFunc("POST /c/verify", u.verify)
	mux.HandleFunc("POST /c/sign", u.submit(false))
	mux.HandleFunc("POST /c/decline", u.submit(true))
}

func (u *ui) ip(r *http.Request) string {
	if u.opts.TrustProxy {
		if f, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ","); f != "" {
			return strings.TrimSpace(f)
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

func (u *ui) open(w http.ResponseWriter, r *http.Request) {
	sec, err := u.s.OpenSession(r.Context(), r.PathValue("token"), u.ip(r), r.UserAgent())
	if err != nil {
		u.fail(w, "en", err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: sec, Path: "/c", MaxAge: int(service.CeremonyTTL.Seconds()),
		HttpOnly: true, Secure: u.opts.Secure, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/c", http.StatusSeeOther)
}

type view struct {
	*service.Ceremony
	T       map[string]string
	Message string
}

func (u *ui) show(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := u.s.Ceremony(ctx, secret(r))
	if err != nil {
		u.fail(w, "en", err)
		return
	}
	if c.Open && c.Challenge == "passed" && c.Outcome == "" {
		if err := u.s.MarkViewed(ctx, secret(r), u.ip(r), r.UserAgent()); err != nil {
			u.fail(w, c.Locale, err)
			return
		}
	}
	u.render(w, http.StatusOK, view{Ceremony: c, T: texts(c.Locale)})
}

func (u *ui) render(w http.ResponseWriter, status int, v view) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = page.Execute(w, v)
}

func (u *ui) fail(w http.ResponseWriter, locale string, err error) {
	e := service.AsError(err)
	tr := texts(locale)
	msg := tr["msg_"+e.Code]
	if msg == "" {
		msg = tr["msg_error"]
	}
	u.render(w, e.Status, view{Ceremony: &service.Ceremony{Locale: locale}, T: tr, Message: msg})
}

func (u *ui) document(w http.ResponseWriter, r *http.Request) {
	b, err := u.s.Document(r.Context(), secret(r))
	if err != nil {
		http.Error(w, http.StatusText(service.AsError(err).Status), service.AsError(err).Status)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/pdf")
	h.Set("Content-Disposition", `inline; filename="document.pdf"`)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "frame-ancestors 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}

// form loads the ceremony and checks the form nonce (CSRF protection).
func (u *ui) form(w http.ResponseWriter, r *http.Request) (*service.Ceremony, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	c, err := u.s.Ceremony(r.Context(), secret(r))
	if err != nil {
		u.fail(w, "en", err)
		return nil, false
	}
	if !hmac.Equal([]byte(r.PostFormValue("nonce")), []byte(c.Nonce)) {
		u.fail(w, c.Locale, &service.Error{Status: 403, Code: "bad_nonce"})
		return nil, false
	}
	return c, true
}

func (u *ui) after(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		http.Redirect(w, r, "/c", http.StatusSeeOther)
		return
	}
	c, cerr := u.s.Ceremony(r.Context(), secret(r))
	if cerr != nil {
		u.fail(w, "en", err)
		return
	}
	e, tr := service.AsError(err), texts(c.Locale)
	msg := tr["msg_"+e.Code]
	if msg == "" {
		msg = tr["msg_error"]
	}
	u.render(w, e.Status, view{Ceremony: c, T: tr, Message: msg})
}

func (u *ui) code(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.form(w, r); ok {
		u.after(w, r, u.s.SendCode(r.Context(), secret(r)))
	}
}

func (u *ui) verify(w http.ResponseWriter, r *http.Request) {
	if _, ok := u.form(w, r); ok {
		u.after(w, r, u.s.VerifyCode(r.Context(), secret(r), r.PostFormValue("code")))
	}
}

func (u *ui) submit(decline bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		to, err := u.s.Submit(r.Context(), secret(r), service.Submission{
			Nonce:          r.PostFormValue("nonce"),
			Decline:        decline,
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
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}
