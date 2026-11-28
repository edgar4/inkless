// Command inkless runs the Inkless service and verifies its evidence
// packages and sealed PDFs.
package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/edgar4/inkless/verify"
)

const usage = `usage:
  inkless verify [flags] <evidence.zip | final.pdf>
  inkless serve
  inkless app create -name NAME [-origin URL]... [-webhook-url URL] [-color #rrggbb]
  inkless keys dev-init -dir DIR

serve and app create read INKLESS_DATABASE_URL. serve also reads
INKLESS_ENV (production|development, default production), INKLESS_KEYS_DIR,
INKLESS_ADDR (:8080), INKLESS_BASE_URL, INKLESS_SECRET (32+ bytes),
INKLESS_TSA_URL and INKLESS_TRUST_PROXY. Until I3 adds KMS signing, serve
runs only with INKLESS_ENV=development and dev keys from keys dev-init.

verify flags (before the file):
  -root THUMBPRINT  pinned key-list root (RFC 7638 SHA-256 thumbprint, base64url)
  -keys FILE        additional signed key list, e.g. a newer keys.json (repeatable)
  -seal-ca FILE     PEM trust anchors for the seal certificate
  -tsa-ca FILE      PEM trust anchors for timestamp authorities
  -json             print the report as JSON

Exit status: 0 when no check failed, 1 when any check failed, 2 on usage errors.
`

const maxInput = 256 << 20

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := strings.Join(args[:min(len(args), 2)], " ")
	var err error
	switch {
	case len(args) > 0 && args[0] == "verify":
		var code int
		if code, err = runVerify(args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "inkless: %v\n", err)
		}
		return code
	case len(args) == 1 && args[0] == "serve":
		err = runServe(stderr)
	case cmd == "app create":
		err = runAppCreate(args[2:], stdout, stderr)
	case cmd == "keys dev-init":
		err = runKeysDevInit(args[2:], stderr)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "inkless: %v\n", err)
		return 1
	}
	return 0
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func runVerify(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var opts verify.Options
	var keys multi
	var sealCA, tsaCA string
	var asJSON bool
	fs.StringVar(&opts.KeyListRoot, "root", "", "")
	fs.Var(&keys, "keys", "")
	fs.StringVar(&sealCA, "seal-ca", "", "")
	fs.StringVar(&tsaCA, "tsa-ca", "", "")
	fs.BoolVar(&asJSON, "json", false, "")
	if err := fs.Parse(args); err != nil {
		return 2, nil
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2, nil
	}
	for _, k := range keys {
		b, err := readFile(k)
		if err != nil {
			return 2, err
		}
		opts.KeyLists = append(opts.KeyLists, b)
	}
	var err error
	if opts.SealRoots, err = loadPool(sealCA); err != nil {
		return 2, err
	}
	if opts.TSARoots, err = loadPool(tsaCA); err != nil {
		return 2, err
	}
	data, err := readFile(fs.Arg(0))
	if err != nil {
		return 2, err
	}

	var r *verify.Report
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		r = verify.PDF(data, opts)
	} else {
		r = verify.Package(data, opts)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(r)
	} else {
		err = r.WriteText(stdout)
	}
	if err != nil {
		return 2, err
	}
	if r.Failed() {
		return 1, nil
	}
	return 0, nil
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err == nil && len(b) > maxInput {
		err = fmt.Errorf("%s exceeds %d bytes", path, maxInput)
	}
	return b, err
}

func loadPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no PEM certificates", path)
	}
	return pool, nil
}
