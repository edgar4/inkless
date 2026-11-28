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
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/edgar4/inkless/storage"
	"github.com/edgar4/inkless/storage/mysql"
	_ "github.com/edgar4/inkless/storage/postgres"
	_ "github.com/edgar4/inkless/storage/sqlite"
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
func Database(ctx context.Context, driverName string) (string, func(), error) {
	if driverName == "sqlite" {
		dir, err := os.MkdirTemp("", "inkless-sqlite-")
		if err != nil {
			return "", nil, err
		}
		return "sqlite:" + filepath.Join(dir, "inkless.db"), func() { os.RemoveAll(dir) }, nil
	}
	base := os.Getenv(serverURL[driverName])
	if base == "" {
		return "", nil, fmt.Errorf("testenv: %s not set", serverURL[driverName])
	}
	name := fmt.Sprintf("inkless_test_%d", time.Now().UnixNano())
	var admin *sql.DB
	var err error
	switch driverName {
	case "postgres":
		admin, err = sql.Open("pgx", base)
	case "mysql":
		var cfg *driver.Config
		if cfg, err = mysql.Config(base); err == nil {
			c, cerr := driver.NewConnector(cfg)
			if err = cerr; err == nil {
				admin = sql.OpenDB(c)
			}
		}
	default:
		err = fmt.Errorf("testenv: unknown driver %q", driverName)
	}
	if err != nil {
		return "", nil, err
	}
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close()
		return "", nil, err
	}
	u, err := url.Parse(base)
	if err != nil {
		admin.Close()
		return "", nil, err
	}
	u.Path = "/" + name
	drop := "DROP DATABASE IF EXISTS " + name
	if driverName == "postgres" {
		drop += " WITH (FORCE)"
	}
	return u.String(), func() {
		_, _ = admin.Exec(drop)
		admin.Close()
	}, nil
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
		t.Cleanup(func() { s.Close(); cleanup() })
		return s
	})
}
