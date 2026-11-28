package main

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/edgar4/inkless/internal/ceremony"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/server"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/internal/signer/awskms"
	"github.com/edgar4/inkless/storage"
	_ "github.com/edgar4/inkless/storage/mysql"
	_ "github.com/edgar4/inkless/storage/postgres"
	_ "github.com/edgar4/inkless/storage/sqlite"
)

var openKMS = func(ctx context.Context, keyID string) (crypto.Signer, error) { return awskms.Open(ctx, keyID) }

type config struct {
	db, addr, public, kms, smtp, tsa string
	trustProxy                       bool
}

func loadConfig() (config, error) {
	c := config{
		db: os.Getenv("INKLESS_DATABASE_URL"), addr: os.Getenv("INKLESS_ADDR"), public: os.Getenv("INKLESS_PUBLIC_URL"),
		kms: os.Getenv("INKLESS_KMS_KEY"), smtp: os.Getenv("INKLESS_SMTP_URL"), tsa: os.Getenv("INKLESS_TSA_URL"),
		trustProxy: os.Getenv("INKLESS_TRUST_PROXY") == "true",
	}
	if c.addr == "" {
		c.addr = ":8080"
	}
	if c.public == "" {
		host, port, err := net.SplitHostPort(c.addr)
		if err != nil {
			return c, fmt.Errorf("INKLESS_ADDR: %w", err)
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "localhost"
		}
		c.public = "http://" + net.JoinHostPort(host, port)
	}
	c.public = strings.TrimRight(c.public, "/")
	u, err := url.Parse(c.public)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return c, errors.New("INKLESS_PUBLIC_URL must be an absolute http(s) URL")
	}
	if !c.dev() {
		var missing []string
		for name, v := range map[string]string{"INKLESS_KMS_KEY": c.kms, "INKLESS_SMTP_URL": c.smtp, "INKLESS_TSA_URL": c.tsa} {
			if v == "" {
				missing = append(missing, name)
			}
		}
		sort.Strings(missing)
		if len(missing) > 0 {
			return c, fmt.Errorf("a non-local INKLESS_PUBLIC_URL needs %s", strings.Join(missing, ", "))
		}
		if u.Scheme != "https" {
			return c, errors.New("a non-local INKLESS_PUBLIC_URL must use https")
		}
	}
	return c, nil
}

// dev reports whether development keys may be used: no KMS key and a
// public URL only this machine can reach.
func (c config) dev() bool {
	if c.kms != "" {
		return false
	}
	u, err := url.Parse(c.public)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".test")
}

func runServe(stderr io.Writer) error {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	c, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := storage.Open(ctx, c.db)
	if err != nil {
		return err
	}
	defer st.Close()

	var keys *signer.Keys
	if c.dev() {
		keys, err = signer.Dev(ctx, st)
	} else {
		var k crypto.Signer
		if k, err = openKMS(ctx, c.kms); err == nil {
			keys, err = signer.Production(ctx, st, k)
		}
	}
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	secret, err := signer.Secret(ctx, st)
	if err != nil {
		return err
	}
	var mailer mail.Mailer = mail.Log{Logger: log}
	if c.smtp != "" {
		u, _ := url.Parse(c.public)
		if mailer, err = mail.ParseSMTP(c.smtp, "inkless@"+u.Hostname()); err != nil {
			return err
		}
	}
	opts := server.Options{Ceremony: ceremony.Options{Secure: strings.HasPrefix(c.public, "https://"), TrustProxy: c.trustProxy}}
	if c.tsa == "" {
		host, port, _ := net.SplitHostPort(c.addr)
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			host = "127.0.0.1"
		}
		c.tsa, opts.DevTSA = "http://"+net.JoinHostPort(host, port)+"/dev/tsa", keys.DevTSA
	}
	s := service.New(st, service.Config{BaseURL: c.public, Secret: secret, Keys: keys, Logger: log, TSAURL: c.tsa, Mailer: mailer})
	srv := &http.Server{
		Addr:              c.addr,
		Handler:           server.Handler(s, opts),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
	}
	go s.Run(ctx, 2*time.Second)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	mode := "production"
	if c.dev() {
		mode = "development (synthetic keys; not for real documents)"
	}
	log.Info("listening", "addr", c.addr, "public_url", c.public, "mode", mode)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func openStore(ctx context.Context) (storage.Store, error) {
	return storage.Open(ctx, os.Getenv("INKLESS_DATABASE_URL"))
}
