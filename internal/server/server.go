// Package server assembles the HTTP handler: API, ceremony pages, health
// check and, in development, a local timestamp authority.
package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/edgar4/inkless/internal/ceremony"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/httpapi"
	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/internal/service"
)

// Options configures Handler.
type Options struct {
	// Ceremony configures the hosted signing pages.
	Ceremony ceremony.Options
	// DevTSA, when set, serves POST /dev/tsa. Development only.
	DevTSA *devpki.Cert
	// MaxPDF is the largest accepted PDF upload in bytes; zero uses the
	// default PDF limit.
	MaxPDF int64
}

// Handler returns the HTTP handler for the API, the ceremony pages and the
// health check.
func Handler(s *service.Service, o Options) http.Handler {
	if o.MaxPDF == 0 {
		o.MaxPDF = pdf.DefaultLimits.MaxBytes
	}
	mux := http.NewServeMux()
	httpapi.Register(mux, s, o.MaxPDF)
	ceremony.Register(mux, s, o.Ceremony)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		body := "ok\n"
		for _, c := range s.Ready(r.Context()) {
			if c.Status == service.CheckFail {
				s.Logger().ErrorContext(r.Context(), "not ready", "check", c.Name, "err", c.Detail)
				status, body = http.StatusServiceUnavailable, "not ready: "+c.Name+"\n"
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	if o.DevTSA != nil {
		mux.Handle("POST /dev/tsa", devpki.TSAHandler(*o.DevTSA, time.Now))
	}
	return middleware(mux, s.Logger(), o.Ceremony.Secure)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	if err != nil {
		return n, fmt.Errorf("write response: %w", err)
	}
	return n, nil
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// middleware gives every request an id (echoed as X-Request-Id), sets the
// security headers on every response and logs method, route, status and
// duration. It never logs the query string or other request data.
func middleware(next http.Handler, log *slog.Logger, https bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := r.Header.Get("X-Request-Id")
		if !requestIDPattern.MatchString(id) {
			b := make([]byte, 12)
			_, _ = rand.Read(b)
			id = hex.EncodeToString(b)
		}
		h := w.Header()
		h.Set("X-Request-Id", id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		if https {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		sw := &statusWriter{ResponseWriter: w}
		rq := r.WithContext(service.WithRequestID(r.Context(), id))
		next.ServeHTTP(sw, rq)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		log.LogAttrs(rq.Context(), slog.LevelInfo, "request",
			slog.String("request_id", id), slog.String("method", r.Method), slog.String("route", rq.Pattern),
			slog.Int("status", sw.status), slog.Duration("duration", time.Since(start)))
	})
}
