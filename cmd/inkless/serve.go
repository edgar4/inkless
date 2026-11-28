package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/edgar4/inkless/internal/ceremony"
	"github.com/edgar4/inkless/internal/mail"
	"github.com/edgar4/inkless/internal/server"
	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/internal/store"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func runServe(stderr io.Writer) error {
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	production := env("INKLESS_ENV", "production") != "development"
	keys, err := signer.LoadDir(os.Getenv("INKLESS_KEYS_DIR"), production)
	if err != nil {
		return fmt.Errorf("keys: %w", err)
	}
	base := strings.TrimRight(env("INKLESS_BASE_URL", "http://localhost:8080"), "/")
	secret := []byte(os.Getenv("INKLESS_SECRET"))
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
		log.Warn("INKLESS_SECRET unset: using a random secret; pending codes break on restart")
	} else if len(secret) < 32 {
		return errors.New("INKLESS_SECRET must be at least 32 bytes")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := store.Open(ctx, os.Getenv("INKLESS_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := store.Migrate(ctx, pool); err != nil {
		return err
	}
	s := service.New(pool, service.Config{
		BaseURL: base, Secret: secret, Keys: keys, Logger: log,
		TSAURL: env("INKLESS_TSA_URL", base+"/dev/tsa"),
		Mailer: mail.Log{Logger: log},
	})
	srv := &http.Server{
		Addr: env("INKLESS_ADDR", ":8080"),
		Handler: server.Handler(s, server.Options{
			Ceremony: ceremony.Options{Secure: strings.HasPrefix(base, "https://"), TrustProxy: os.Getenv("INKLESS_TRUST_PROXY") == "true"},
			DevTSA:   keys.DevTSA,
		}),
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
	log.Info("listening", "addr", srv.Addr, "base_url", base, "environment", map[bool]string{true: "production", false: "development"}[production])
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runAppCreate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var a service.NewApplication
	var origins multi
	fs.StringVar(&a.Name, "name", "", "application name shown to signers")
	fs.StringVar(&a.BrandColor, "color", "", "brand colour, #rrggbb")
	fs.StringVar(&a.WebhookURL, "webhook-url", "", "webhook endpoint")
	fs.Var(&origins, "origin", "allowed return_url origin (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a.AllowedOrigins = origins
	ctx := context.Background()
	pool, err := store.Open(ctx, os.Getenv("INKLESS_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := store.Migrate(ctx, pool); err != nil {
		return err
	}
	c, err := service.New(pool, service.Config{}).CreateApplication(ctx, a)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]string{"application_id": c.ApplicationID, "api_key": c.APIKey, "webhook_secret": c.WebhookSecret})
}

func runKeysDevInit(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys dev-init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "directory for the development key set")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	err := signer.InitDevDir(*dir)
	if errors.Is(err, signer.ErrKeysExist) {
		fmt.Fprintf(stderr, "%s already holds keys; leaving them\n", *dir)
		return nil
	}
	return err
}
