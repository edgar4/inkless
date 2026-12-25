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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/edgar4/inkless/blob"
	_ "github.com/edgar4/inkless/blob/disk" // registers the file driver
	_ "github.com/edgar4/inkless/blob/s3"   // registers the s3 driver
	"github.com/edgar4/inkless/internal/ceremony"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/server"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/signer"
	_ "github.com/edgar4/inkless/internal/signer/awskms"  // registers the awskms key provider
	_ "github.com/edgar4/inkless/internal/signer/transit" // registers the transit key providers
	"github.com/edgar4/inkless/storage"
	_ "github.com/edgar4/inkless/storage/mysql"    // registers the mysql driver
	_ "github.com/edgar4/inkless/storage/postgres" // registers the postgres driver
	_ "github.com/edgar4/inkless/storage/sqlite"   // registers the sqlite driver
)

type config struct {
	db, blobs, addr, public, key, smtp, tsa string
	trustProxy, webhookPrivate              bool
	// dev selects synthetic keys, logged email and the built-in test TSA.
	dev bool
}

func loadConfig(dev bool) (config, error) {
	c := config{
		dev: dev, db: os.Getenv("INKLESS_DATABASE_URL"), blobs: os.Getenv("INKLESS_BLOB_URL"), addr: os.Getenv("INKLESS_ADDR"), public: os.Getenv("INKLESS_PUBLIC_URL"),
		key: os.Getenv("INKLESS_SIGNING_KEY"), smtp: os.Getenv("INKLESS_SMTP_URL"), tsa: os.Getenv("INKLESS_TSA_URL"),
	}
	if v := os.Getenv("INKLESS_KMS_KEY"); v != "" {
		return c, fmt.Errorf("INKLESS_KMS_KEY was replaced by INKLESS_SIGNING_KEY=awskms:%s", v)
	}
	for name, dst := range map[string]*bool{"INKLESS_TRUST_PROXY": &c.trustProxy, "INKLESS_WEBHOOK_PRIVATE": &c.webhookPrivate} {
		if v := os.Getenv(name); v != "" {
			var err error
			if *dst, err = strconv.ParseBool(v); err != nil {
				return c, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if c.addr == "" {
		c.addr = ":8080"
		if dev {
			c.addr = "127.0.0.1:8080"
		}
	}
	host, port, err := net.SplitHostPort(c.addr)
	if err != nil {
		return c, fmt.Errorf("INKLESS_ADDR: %w", err)
	}
	c.public = strings.TrimRight(c.public, "/")
	if dev {
		if c.public == "" {
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "localhost"
			}
			c.public = "http://" + net.JoinHostPort(host, port)
		}
		if u, perr := url.Parse(c.public); perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, errors.New("INKLESS_PUBLIC_URL must be an absolute http(s) URL")
		}
		if c.key != "" || !isLocalURL(c.public) {
			return c, errors.New("inkless dev is for development only: unset INKLESS_SIGNING_KEY and use a local INKLESS_PUBLIC_URL, or run inkless serve")
		}
		return c, nil
	}
	var missing []string
	for name, v := range map[string]string{"INKLESS_PUBLIC_URL": c.public, "INKLESS_SIGNING_KEY": c.key, "INKLESS_SMTP_URL": c.smtp, "INKLESS_TSA_URL": c.tsa} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return c, fmt.Errorf("serve needs %s; for local development run inkless dev", strings.Join(missing, ", "))
	}
	for name, v := range map[string]string{"INKLESS_PUBLIC_URL": c.public, "INKLESS_TSA_URL": c.tsa} {
		if u, perr := url.Parse(v); perr != nil || u.Scheme != "https" || u.Host == "" {
			return c, fmt.Errorf("%s must be an https URL", name)
		}
	}
	return c, nil
}

func isLocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".test")
}

func runServe(stderr io.Writer, dev *devMode) (err error) {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	if dev != nil {
		log = slog.New(slog.NewTextHandler(stderr, nil))
	}
	c, err := loadConfig(dev != nil)
	if err != nil {
		return err
	}
	if dev != nil {
		if perr := dev.prepare(&c); perr != nil {
			return perr
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := storage.Open(ctx, c.db)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() { err = closeStore(st, err) }()
	s, opts, err := build(ctx, &c, st, log)
	if err != nil {
		return err
	}
	if dev != nil {
		if derr := dev.start(ctx, &c, s); derr != nil {
			return derr
		}
	}
	srv := &http.Server{
		Addr:              c.addr,
		Handler:           server.Handler(s, opts),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	jobsDone := make(chan struct{})
	go func() {
		s.Run(ctx, 2*time.Second)
		close(jobsDone)
	}()
	defer func() {
		stop()
		<-jobsDone
	}()
	shutdown := make(chan error, 1)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		shutdown <- srv.Shutdown(sctx)
	}()
	mode := "production"
	if c.dev {
		mode = "development (synthetic keys; not for real documents)"
	}
	log.Info("listening", "addr", c.addr, "public_url", c.public, "mode", mode)
	if err = srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen on %s: %w", c.addr, err)
	}
	if err = <-shutdown; err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// build opens what the service needs from c: document store, keys, secret
// and mailer.
func build(ctx context.Context, c *config, st storage.Store, log *slog.Logger) (*service.Service, server.Options, error) {
	opts := server.Options{Ceremony: ceremony.Options{Secure: strings.HasPrefix(c.public, "https://"), TrustProxy: c.trustProxy}}
	blobs, err := blob.Open(ctx, c.blobs)
	if err != nil {
		return nil, opts, fmt.Errorf("INKLESS_BLOB_URL: %w", err)
	}
	var keys *signer.Keys
	if c.dev {
		keys, err = signer.Dev(ctx, st)
	} else {
		var k crypto.Signer
		if k, err = signer.OpenKey(ctx, c.key); err == nil {
			keys, err = signer.Production(ctx, st, k)
		}
	}
	if err != nil {
		return nil, opts, fmt.Errorf("keys: %w", err)
	}
	secret, err := signer.Secret(ctx, st)
	if err != nil {
		return nil, opts, fmt.Errorf("server secret: %w", err)
	}
	var mailer mail.Mailer = mail.Log{Logger: log}
	if c.smtp != "" {
		u, _ := url.Parse(c.public)
		relay, perr := mail.ParseSMTP(c.smtp, "inkless@"+u.Hostname())
		if perr != nil {
			return nil, opts, fmt.Errorf("INKLESS_SMTP_URL: %w", perr)
		}
		relay.AllowPlaintext = c.dev
		mailer = relay
	}
	if c.tsa == "" {
		host, port, _ := net.SplitHostPort(c.addr)
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			host = "127.0.0.1"
		}
		c.tsa, opts.DevTSA = "http://"+net.JoinHostPort(host, port)+"/dev/tsa", keys.DevTSA
	}
	return service.New(st, service.Config{
		BaseURL: c.public, Blobs: blobs, Secret: secret, Keys: keys, Logger: log, TSAURL: c.tsa, Mailer: mailer,
		Development: c.dev, WebhookPrivate: c.webhookPrivate,
	}), opts, nil
}

// openStore opens the database at INKLESS_DATABASE_URL. With devToo it may
// be the one inkless dev created instead; commands that publish keys or
// delete files never guess.
func openStore(ctx context.Context, devToo bool) (storage.Store, error) {
	db := os.Getenv("INKLESS_DATABASE_URL")
	if devToo {
		db, _ = storeURLs()
	}
	st, err := storage.Open(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	return st, nil
}

func runHealthcheck() error {
	addr := os.Getenv("INKLESS_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("INKLESS_ADDR: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/readyz", http.NoBody) //nolint:gosec // loopback URL; only the port comes from the operator
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // loopback URL; only the port comes from the operator
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: status %d", resp.StatusCode)
	}
	return nil
}

// storeURLs returns the database and document store URLs from the
// environment, or the ones inkless dev created in this directory. With an
// inkless.db here too, it leaves the default in place, which is what serve
// opens.
func storeURLs() (db, blobs string) {
	db, blobs = os.Getenv("INKLESS_DATABASE_URL"), os.Getenv("INKLESS_BLOB_URL")
	if dev := filepath.Join(devDir, "dev.db"); db == "" && fileExists(dev) && !fileExists("inkless.db") {
		db = "sqlite:" + dev
		if blobs == "" {
			blobs = "file:" + filepath.Join(devDir, "blobs")
		}
	}
	return db, blobs
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
