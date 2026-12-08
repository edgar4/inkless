// Package mysql registers the storage driver for
// mysql://user:password@host:port/database URLs, using go-sql-driver/mysql.
// It needs MySQL 8.0 or later (or a compatible server) with InnoDB.
// Several Inkless instances may share one database.
package mysql

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"strings"
	"time"

	driver "github.com/go-sql-driver/mysql"

	"github.com/edgar4/inkless/storage"
	"github.com/edgar4/inkless/storage/sqlstore"
)

//go:embed migrations/*.sql
var migrations embed.FS

func init() { storage.Register("mysql", Open) }

// Open connects to the database at u and migrates it.
func Open(ctx context.Context, u string) (storage.Store, error) {
	cfg, err := dsnConfig(u)
	if err != nil {
		return nil, err
	}
	conn, err := driver.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("mysql: connector: %w", err)
	}
	db := sql.OpenDB(conn)
	m, _ := fs.Sub(migrations, "migrations")
	s, err := sqlstore.New(ctx, db, dialect(m))
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// dsnConfig converts a mysql:// URL to a driver configuration. Query
// parameters are passed to the driver as DSN parameters.
func dsnConfig(u string) (*driver.Config, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("mysql: parse url: %w", err)
	}
	addr := pu.Host
	if !strings.Contains(addr, ":") {
		addr += ":3306"
	}
	q := pu.Query()
	if q.Get("transaction_isolation") == "" {
		q.Set("transaction_isolation", "'READ-COMMITTED'")
	}
	var user string
	if pu.User != nil {
		pw, _ := pu.User.Password()
		user = pu.User.Username() + ":" + pw + "@"
	}
	cfg, err := driver.ParseDSN(user + "tcp(" + addr + ")" + pu.Path + "?" + q.Encode())
	if err != nil {
		return nil, fmt.Errorf("mysql: %w", err)
	}
	cfg.Loc = time.UTC
	cfg.ClientFoundRows = true
	return cfg, nil
}

func dialect(m fs.FS) sqlstore.Dialect {
	return sqlstore.Dialect{
		Migrations: m,
		Duplicate: func(err error) bool {
			var e *driver.MySQLError
			return errors.As(err, &e) && e.Number == 1062
		},
		Conflict: func(err error) bool {
			var e *driver.MySQLError
			return errors.As(err, &e) && (e.Number == 1062 || e.Number == 1213 || e.Number == 1205)
		},
		Lock: lock,
	}
}

func lock(ctx context.Context, c *sql.Conn) (func(), error) {
	var ok sql.NullInt64
	if err := c.QueryRowContext(ctx, `SELECT GET_LOCK('inkless_migrate', 60)`).Scan(&ok); err != nil {
		return nil, fmt.Errorf("mysql: take migration lock: %w", err)
	}
	if ok.Int64 != 1 {
		return nil, errors.New("mysql: could not take the migration lock")
	}
	return func() { _, _ = c.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK('inkless_migrate')`) }, nil
}
