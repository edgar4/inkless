// Package server assembles the HTTP handler: API, ceremony pages, health
// check and, in development, a local timestamp authority.
package server

import (
	"net/http"
	"time"

	"github.com/edgar4/inkless/internal/ceremony"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/httpapi"
	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/internal/service"
)

type Options struct {
	Ceremony ceremony.Options
	// DevTSA, when set, serves POST /dev/tsa. Development only.
	DevTSA *devpki.Cert
	MaxPDF int64
}

func Handler(s *service.Service, o Options) http.Handler {
	if o.MaxPDF == 0 {
		o.MaxPDF = pdf.DefaultLimits.MaxBytes
	}
	mux := http.NewServeMux()
	httpapi.Register(mux, s, o.MaxPDF)
	ceremony.Register(mux, s, o.Ceremony)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	if o.DevTSA != nil {
		mux.Handle("POST /dev/tsa", devpki.TSAHandler(*o.DevTSA, time.Now))
	}
	return mux
}
