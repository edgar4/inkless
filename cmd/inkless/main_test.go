package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/verify"
)

// The committed fixture guards format stability: packages produced earlier
// must keep verifying.
const dir = "../../testdata/fixture"

func trustArgs(t *testing.T) []string {
	root, err := os.ReadFile(filepath.Join(dir, "root.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return []string{
		"-root", strings.TrimSpace(string(root)),
		"-seal-ca", filepath.Join(dir, "seal-ca.pem"), "-tsa-ca", filepath.Join(dir, "tsa-ca.pem"),
	}
}

func TestVerifyCommittedFixture(t *testing.T) {
	var out, errOut bytes.Buffer
	args := append(append([]string{"verify"}, trustArgs(t)...), "-json", filepath.Join(dir, "evidence.zip"))
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	var r verify.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Result != verify.Passed || len(r.Checks) != 6 {
		t.Fatalf("report: %+v", r)
	}
}

func TestVerifyTamperedExitsOne(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(dir, "final.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	b[100] ^= 1
	path := filepath.Join(t.TempDir(), "final.pdf")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run(append(append([]string{"verify"}, trustArgs(t)...), path), &out, &out); code != 1 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

func TestMerge(t *testing.T) {
	tmp := t.TempDir()
	in := filepath.Join(tmp, "in.pdf")
	if err := os.WriteFile(in, fixture.SyntheticPDF("Synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(tmp, "out.pdf")
	var msg bytes.Buffer
	if code := run([]string{"merge", "-out", out, in, in}, &msg, &msg); code != 0 {
		t.Fatalf("exit %d: %s", code, msg.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := pdf.Inspect(b, pdf.DefaultLimits); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	if code := run([]string{"merge", "-out", out, in, filepath.Join(dir, "final.pdf")}, &msg, &msg); code != 1 {
		t.Fatalf("signed input: exit %d", code)
	}
}

func TestUsage(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{nil, {"verify"}, {"nope"}, {"verify", "-seal-ca", "missing.pem", "x.zip"}, {"merge", "-out", "x.pdf", "a.pdf"}} {
		if code := run(args, &out, &out); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
