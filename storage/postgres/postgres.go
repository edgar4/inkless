// Package postgres registers the storage driver for postgres:// and
// postgresql:// URLs, using pgx. Several Inkless instances may share one
// database.
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"github.com/edgar4/inkless/storage"
	"github.com/edgar4/inkless/storage/sqlstore"
)

//go:embed migrations/*.sql
var migrations embed.FS

const lockID = 7419001

func init() {
	storage.Register("postgres", Open)
	storage.Register("postgresql", Open)
}

func lock(ctx context.Context, c *sql.Conn) (func(), error) {
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockID); err != nil {
		return nil, fmt.Errorf("postgres: take migration lock: %w", err)
	}
	return func() { _, _ = c.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockID) }, nil
}

// Open connects to the database at u and migrates it.
func Open(ctx context.Context, u string) (storage.Store, error) {
	db, err := sql.Open("pgx", u)
	if err != nil {
		return nil, fmt.Errorf("postgres: open: %w", err)
	}
	m, _ := fs.Sub(migrations, "migrations")
	s, err := sqlstore.New(ctx, db, sqlstore.Dialect{
		Migrations:   m,
		Numbered:     true,
		InsertIgnore: sqlstore.IgnoreSuffix,
		Conflict: func(err error) bool {
			var e *pgconn.PgError
			return errors.As(err, &e) && (e.Code == "23505" || e.Code == "40001" || e.Code == "40P01")
		},
		Lock: lock,
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}
