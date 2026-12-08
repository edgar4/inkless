package sqlite_test

import (
	"database/sql"
	"path/filepath"
	"testing"
	"testing/fstest"

	_ "github.com/edgar4/inkless/storage/sqlite"
	"github.com/edgar4/inkless/storage/sqlstore"
)

func TestFailedMigrationRollsBack(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	m := fstest.MapFS{"0001_bad.sql": {Data: []byte("CREATE TABLE a (x INT);\nCREATE TABLE a (x INT);\n")}}
	if _, err = sqlstore.New(t.Context(), db, sqlstore.Dialect{Migrations: m}); err == nil {
		t.Fatal("bad migration applied")
	}
	var n int
	if err = db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'a'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("table a left behind: %d, %v", n, err)
	}
	if err = db.QueryRow(`SELECT COUNT(*) FROM inkless_migrations`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("migration recorded: %d, %v", n, err)
	}
}
