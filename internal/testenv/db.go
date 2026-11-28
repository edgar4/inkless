// Package testenv runs an in-process Inkless with a throwaway database, dev
// keys, a local TSA and a capturing mailer, plus a scripted browser for the
// ceremony. For tests and examples only.
package testenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/jackc/pgx/v5"
)

// ErrNoDatabase means neither INKLESS_TEST_DATABASE_URL nor local Postgres
// binaries (initdb, pg_ctl) are available.
var ErrNoDatabase = errors.New("testenv: set INKLESS_TEST_DATABASE_URL or install Postgres (initdb, pg_ctl)")

// Database returns the URL of a fresh, empty database and a cleanup func.
// It uses INKLESS_TEST_DATABASE_URL (a role allowed to create databases) or
// starts a temporary local cluster.
func Database(ctx context.Context) (string, func(), error) {
	base, stop := os.Getenv("INKLESS_TEST_DATABASE_URL"), func() {}
	if base == "" {
		var err error
		if base, stop, err = startLocal(); err != nil {
			return "", nil, err
		}
	}
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		stop()
		return "", nil, err
	}
	defer conn.Close(ctx)
	name := "inkless_test_" + randHex()
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		stop()
		return "", nil, err
	}
	u, err := url.Parse(base)
	if err != nil {
		stop()
		return "", nil, err
	}
	u.Path = "/" + name
	return u.String(), func() {
		if c, err := pgx.Connect(context.Background(), base); err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			c.Close(context.Background())
		}
		stop()
	}, nil
}

func startLocal() (string, func(), error) {
	initdb, err1 := exec.LookPath("initdb")
	pgctl, err2 := exec.LookPath("pg_ctl")
	if err1 != nil || err2 != nil {
		return "", nil, ErrNoDatabase
	}
	dir, err := os.MkdirTemp("", "inkless-pg-")
	if err != nil {
		return "", nil, err
	}
	data := filepath.Join(dir, "data")
	if out, err := exec.Command(initdb, "-D", data, "-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-sync").CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("initdb: %v: %s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.RemoveAll(dir)
		return "", nil, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	opts := fmt.Sprintf("-p %d -k %s -c listen_addresses=127.0.0.1 -c fsync=off -c max_connections=200", port, dir)
	if out, err := exec.Command(pgctl, "-D", data, "-o", opts, "-l", filepath.Join(dir, "log"), "-w", "start").CombinedOutput(); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("pg_ctl start: %v: %s", err, out)
	}
	stop := func() {
		_ = exec.Command(pgctl, "-D", data, "-m", "immediate", "-w", "stop").Run()
		os.RemoveAll(dir)
	}
	return fmt.Sprintf("postgres://postgres@127.0.0.1:%d/postgres?sslmode=disable", port), stop, nil
}
