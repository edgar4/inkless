// Package arch enforces the package dependency rules in docs/architecture.md.
package arch

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/edgar4/inkless/"

// allowed lists, for each package, the packages of this module it may
// import. A package missing from the list fails the test, so every new
// package and dependency is a deliberate decision.
var allowed = map[string][]string{
	"blob":     {},
	"client":   {},
	"evidence": {},
	"storage":  {},
	"verify":   {"evidence"},

	"blob/disk":     {"blob"},
	"blob/s3":       {"blob"},
	"blob/blobtest": {"blob"},

	"storage/sqlstore":    {"storage"},
	"storage/sqlite":      {"storage", "storage/sqlstore"},
	"storage/postgres":    {"storage", "storage/sqlstore"},
	"storage/mysql":       {"storage", "storage/sqlstore"},
	"storage/storagetest": {"storage"},

	"internal/arch":           {},
	"internal/devpki":         {},
	"internal/mail":           {},
	"internal/tsa":            {},
	"internal/pack":           {"evidence"},
	"internal/seal":           {"internal/tsa"},
	"internal/pdf":            {"internal/seal"},
	"internal/signer":         {"evidence", "internal/devpki", "internal/pack", "storage"},
	"internal/signer/awskms":  {"internal/signer"},
	"internal/signer/transit": {"internal/signer"},
	"internal/service":        {"blob", "client", "evidence", "internal/mail", "internal/pack", "internal/pdf", "internal/seal", "internal/signer", "internal/tsa", "storage"},
	"internal/ceremony":       {"internal/service"},
	"internal/httpapi":        {"client", "evidence", "internal/service", "verify"},
	"internal/server":         {"internal/ceremony", "internal/devpki", "internal/httpapi", "internal/pdf", "internal/service"},

	"internal/fixture": {"evidence", "internal/devpki", "internal/pack", "internal/seal", "internal/tsa"},
	"internal/testenv": {"blob", "blob/disk", "client", "internal/devpki", "internal/fixture", "internal/mail", "internal/server", "internal/service", "internal/signer", "storage", "storage/mysql", "storage/postgres", "storage/sqlite", "storage/storagetest", "verify"},

	"cmd/inkless":         {"blob", "blob/disk", "blob/s3", "client", "evidence", "internal/ceremony", "internal/mail", "internal/pdf", "internal/server", "internal/service", "internal/signer", "internal/signer/awskms", "internal/signer/transit", "storage", "storage/mysql", "storage/postgres", "storage/sqlite", "verify"},
	"cmd/inkless-fixture": {"internal/devpki", "internal/fixture"},
	"examples/client":     {"client"},
	"examples/curl":       {},
	"examples/receiver":   {"client"},
	"examples/e2e":        {"client", "internal/devpki", "internal/fixture", "internal/mail", "internal/service", "internal/signer", "internal/signer/transit", "internal/testenv", "verify"},
}

func TestLayering(t *testing.T) {
	out, err := exec.Command("go", "list", "-json", "../../...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p struct {
			ImportPath string
			Imports    []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(p.ImportPath, module)
		ok, known := allowed[name]
		if !known {
			t.Errorf("%s: not in the layering table", name)
			continue
		}
		for _, imp := range p.Imports {
			if dep, own := strings.CutPrefix(imp, module); own && !slices.Contains(ok, dep) {
				t.Errorf("%s must not import %s", name, dep)
			}
		}
	}
}
