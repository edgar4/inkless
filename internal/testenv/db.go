// Package testenv runs an in-process Inkless with a throwaway database, dev
// keys, a local TSA and a capturing mailer, plus a scripted browser for the
// ceremony. For tests and examples only.
package testenv

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/edgar4/inkless/storage"
	_ "github.com/edgar4/inkless/storage/mysql"    // registers the mysql driver
	_ "github.com/edgar4/inkless/storage/postgres" // registers the postgres driver
	_ "github.com/edgar4/inkless/storage/sqlite"   // registers the sqlite driver
	"github.com/edgar4/inkless/storage/storagetest"
)

var serverURL = map[string]string{"postgres": "INKLESS_TEST_POSTGRES_URL", "mysql": "INKLESS_TEST_MYSQL_URL"}

// Drivers returns the drivers to test: sqlite always, postgres and mysql
// when INKLESS_TEST_POSTGRES_URL or INKLESS_TEST_MYSQL_URL is set (a user
// that may create databases).
func Drivers() []string {
	out := []string{"sqlite"}
	for _, d := range []string{"postgres", "mysql"} {
		if os.Getenv(serverURL[d]) != "" {
			out = append(out, d)
		}
	}
	return out
}

// Database creates an empty database for driver and returns its URL and a
// cleanup func.
func Database(ctx context.Context, driverName string) (dbURL string, cleanup func(), err error) {
	if driverName == "sqlite" {
		dir, mkErr := os.MkdirTemp("", "inkless-sqlite-")
		if mkErr != nil {
			return "", nil, fmt.Errorf("testenv: create temp dir: %w", mkErr)
		}
		return "sqlite:" + filepath.Join(dir, "inkless.db"), func() { _ = os.RemoveAll(dir) }, nil
	}
	base := os.Getenv(serverURL[driverName])
	if base == "" {
		return "", nil, fmt.Errorf("testenv: %s not set", serverURL[driverName])
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", nil, fmt.Errorf("testenv: parse %s: %w", serverURL[driverName], err)
	}
	admin, err := openAdmin(driverName, u)
	if err != nil {
		return "", nil, err
	}
	name := "inkless_test_" + randHex()
	if _, err = admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil { //nolint:gosec // name is generated hex, and identifiers cannot be bound
		_ = admin.Close()
		return "", nil, fmt.Errorf("testenv: create database: %w", err)
	}
	u.Path = "/" + name
	drop := "DROP DATABASE IF EXISTS " + name //nolint:gosec // name is generated hex, and identifiers cannot be bound
	if driverName == "postgres" {
		drop += " WITH (FORCE)"
	}
	return u.String(), func() {
		_, _ = admin.ExecContext(context.WithoutCancel(ctx), drop) //nolint:gosec // name is generated hex, and identifiers cannot be bound
		_ = admin.Close()
	}, nil
}

func openAdmin(driverName string, base *url.URL) (*sql.DB, error) {
	var driver, dsn string
	switch driverName {
	case "postgres":
		driver, dsn = "pgx", base.String()
	case "mysql":
		driver, dsn = "mysql", base.User.String()+"@tcp("+base.Host+")/"
	default:
		return nil, fmt.Errorf("testenv: unknown driver %q", driverName)
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("testenv: open %s: %w", driverName, err)
	}
	return db, nil
}

// Conformance runs the storage conformance suite against driver, skipping
// when its server URL is not configured.
func Conformance(t *testing.T, driverName string) {
	if driverName != "sqlite" && os.Getenv(serverURL[driverName]) == "" {
		t.Skip(serverURL[driverName] + " not set")
	}
	storagetest.Run(t, func(t *testing.T) storage.Store {
		u, cleanup, err := Database(context.Background(), driverName)
		if err != nil {
			t.Fatal(err)
		}
		s, err := storage.Open(context.Background(), u)
		if err != nil {
			cleanup()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := s.Close(); closeErr != nil {
				t.Error(closeErr)
			}
			cleanup()
		})
		return s
	})
}
