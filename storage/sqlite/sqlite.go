// Package sqlite registers the default storage driver for URLs of the form
// sqlite:PATH (sqlite:inkless.db, sqlite:///var/lib/inkless.db). It uses the
// pure-Go modernc.org/sqlite, so no cgo is needed. A SQLite store serves
// one Inkless instance only.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/edgar4/inkless/storage"
	"github.com/edgar4/inkless/storage/sqlstore"
)

func init() { storage.Register("sqlite", Open) }

// Open opens or creates the database file named by u.
func Open(ctx context.Context, u string) (storage.Store, error) {
	path := strings.TrimPrefix(strings.TrimPrefix(u, "sqlite:"), "//")
	if path == "" {
		return nil, errors.New("sqlite: empty path")
	}
	q := url.Values{"_pragma": {"busy_timeout(10000)", "journal_mode(WAL)", "foreign_keys(1)", "synchronous(NORMAL)"}, "_txlock": {"immediate"}}
	dsn := url.URL{Scheme: "file", Opaque: escapePath(path), RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}
	db.SetMaxOpenConns(1)
	s, err := sqlstore.New(ctx, db, sqlstore.Dialect{
		InsertIgnore: sqlstore.IgnoreSuffix,
		Conflict: func(err error) bool {
			var e *sqlite.Error
			if !errors.As(err, &e) {
				return false
			}
			switch e.Code() {
			case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
				return true
			}
			c := e.Code() & 0xff
			return c == sqlite3.SQLITE_BUSY || c == sqlite3.SQLITE_LOCKED
		},
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func escapePath(path string) string {
	return strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}
