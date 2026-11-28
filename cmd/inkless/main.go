// Command inkless runs the Inkless service and verifies its evidence
// packages and sealed PDFs.
package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/edgar4/inkless/verify"
)

const usage = `usage:
  inkless serve
  inkless verify [-root T] [-keys FILE]... [-seal-ca FILE] [-tsa-ca FILE] [-json] FILE
  inkless apps create -name NAME [-origin URL]... [-webhook-url URL] [-color #rrggbb]
  inkless apps list
  inkless apps update [-name N] [-origin URL]... [-webhook-url URL] [-color C] APP_ID
  inkless apps rotate-key APP_ID
  inkless apps rotate-secret [-overlap 24h] APP_ID
  inkless keys root -out root.key
  inkless keys add -root root.key -list keys.json -kid KID (-kms KEY_ID | -public pub.pem) [-overlap 24h]
  inkless keys compromise -root root.key -list keys.json -kid KID [-at RFC3339]
  inkless keys csr -kms KEY_ID -cn NAME
  inkless keys publish [-list keys.json] [-chain seal-chain.pem] [-seal-ca FILE] [-tsa-ca FILE]
  inkless keys trust -out DIR

Configuration is read from the environment; see the README. serve, apps
and keys publish|trust use INKLESS_DATABASE_URL (default sqlite:inkless.db).

verify checks an evidence package (.zip) or a sealed PDF:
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
	case len(args) > 1 && args[0] == "apps":
		err = runApps(args[1], args[2:], stdout, stderr)
	case len(args) > 1 && args[0] == "keys":
		err = runKeys(args[1], args[2:], stdout, stderr)
	default:
		err = errUsage
	}
	if errors.Is(err, errUsage) || errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "inkless: %v\n", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("usage")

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
