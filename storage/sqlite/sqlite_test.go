package sqlite_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edgar4/inkless/internal/testenv"
	"github.com/edgar4/inkless/storage"
)

func TestConformance(t *testing.T) { testenv.Conformance(t, "sqlite") }

func TestOpenSpecialCharacterPaths(t *testing.T) {
	for _, name := range []string{"plain.db", "with space.db", "q?mark.db", "hash#tag.db", "per%cent.db", "per%3fcent.db"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			s, err := storage.Open(t.Context(), "sqlite:"+path)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err = os.Stat(path); err != nil {
				t.Fatalf("database not at requested path: %v", err)
			}
		})
	}
}
