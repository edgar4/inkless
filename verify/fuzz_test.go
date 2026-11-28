package verify_test

import (
	"os"
	"testing"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/verify"
)

func fixtureFile(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := os.ReadFile("../testdata/fixture/" + name)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func assertUntrusted(t *testing.T, r *verify.Report, input string) {
	t.Helper()
	if r == nil || r.Input != input || len(r.Checks) != 6 {
		t.Fatalf("malformed report: %+v", r)
	}
	if r.Result == verify.Passed {
		t.Fatalf("passed without trust anchors: %+v", r)
	}
	for _, c := range r.Checks {
		if c.Name == "" || c.Reason == "" {
			t.Fatalf("incomplete check: %+v", c)
		}
	}
}

func FuzzPackage(f *testing.F) {
	f.Add(fixtureFile(f, "evidence.zip"))
	f.Add([]byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		assertUntrusted(t, verify.Package(data, verify.Options{}), "package")
	})
}

// FuzzPackageFile replaces one entry of the fixture package and rewrites the
// manifest so the damage reaches the checks behind the manifest check.
func FuzzPackageFile(f *testing.F) {
	zipData := fixtureFile(f, "evidence.zip")
	for i := range evidence.RequiredFiles {
		f.Add(uint8(i), []byte{})
	}
	f.Add(uint8(2), []byte(`{"format":"inkless-evidence/1","events":[{}]}`))
	f.Fuzz(func(t *testing.T, which uint8, content []byte) {
		files, err := evidence.ReadZip(zipData, evidence.DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		files[evidence.RequiredFiles[int(which)%len(evidence.RequiredFiles)]] = content
		if files[evidence.FileManifest], err = pack.NewManifest("req", files); err != nil {
			t.Fatal(err)
		}
		mutated, err := pack.WriteZip(files)
		if err != nil {
			t.Fatal(err)
		}
		assertUntrusted(t, verify.Package(mutated, verify.Options{}), "package")
	})
}

func FuzzPDF(f *testing.F) {
	f.Add(fixtureFile(f, "final.pdf"))
	f.Add([]byte("%PDF-1.7\n%%EOF"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		assertUntrusted(t, verify.PDF(data, verify.Options{}), "pdf")
	})
}
