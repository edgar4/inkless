package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/edgar4/inkless/internal/service"
	"github.com/edgar4/inkless/storage"
)

func runDoctor(stdout io.Writer) (err error) {
	var checks []service.Check
	fail := func(name string, err error) error {
		checks = append(checks, service.Check{Name: name, Status: service.CheckFail, Detail: err.Error()})
		return printChecks(stdout, checks)
	}
	c, err := loadConfig()
	if err != nil {
		return fail("settings", err)
	}
	checks = append(checks, service.Check{Name: "settings", Status: service.CheckOK, Detail: mode(&c)})
	if c.db == "" && fileExists(filepath.Join(devDir, "dev.db")) {
		c.db = "sqlite:" + filepath.Join(devDir, "dev.db")
		if c.blobs == "" {
			c.blobs = "file:" + filepath.Join(devDir, "blobs")
		}
	}
	if c.db == "" && !fileExists("inkless.db") {
		return fail("database", errors.New("no INKLESS_DATABASE_URL and no inkless.db here"))
	}
	ctx := context.Background()
	st, err := storage.Open(ctx, c.db)
	if err != nil {
		return fail("database", err)
	}
	defer func() { err = closeStore(st, err) }()
	s, _, err := build(ctx, &c, st, slog.New(slog.DiscardHandler))
	if err != nil {
		return fail("startup", err)
	}
	checks = append(checks, s.Diagnose(ctx)...)
	checks = append(checks, publicCheck(ctx, c.public))
	return printChecks(stdout, checks)
}

func mode(c *config) string {
	if c.dev() {
		return "development mode at " + c.public
	}
	return "production mode at " + c.public
}

func publicCheck(ctx context.Context, public string) service.Check {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ch := service.Check{Name: "public URL", Status: service.CheckWarn, Detail: public + "/healthz is not reachable; is the server running behind its proxy?"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, public+"/healthz", http.NoBody)
	if err != nil {
		return ch
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // G704: the operator's own public URL
	if err != nil {
		return ch
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		ch.Status, ch.Detail = service.CheckOK, public
	}
	return ch
}

func printChecks(w io.Writer, checks []service.Check) error {
	failed := false
	for _, c := range checks {
		line := fmt.Sprintf("%-5s %s", c.Status, c.Name)
		if c.Detail != "" {
			line += ": " + c.Detail
		}
		emit(w, "%s\n", line)
		failed = failed || c.Status == service.CheckFail
	}
	if failed {
		return errCheckFailed
	}
	return nil
}
