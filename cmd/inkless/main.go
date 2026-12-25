// Command inkless runs the Inkless service and verifies its evidence
// packages and sealed PDFs.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/edgar4/inkless/internal/pdf"
	"github.com/edgar4/inkless/verify"
)

const usage = `usage:
  inkless dev [-origin URL]... [-webhook-url URL]
  inkless serve
  inkless version
  inkless doctor
  inkless healthcheck
  inkless merge -out FILE FILE FILE...
  inkless verify [-root T] [-keys FILE]... [-seal-ca FILE] [-tsa-ca FILE] [-json] FILE
  inkless apps create -name NAME [-origin URL]... [-webhook-url URL] [THEME FLAGS]
  inkless apps list
  inkless apps update [-name N] [-origin URL]... [-webhook-url URL] [THEME FLAGS] [APP_ID]
      THEME FLAGS: [-color #rrggbb] [-background #rrggbb] [-surface #rrggbb] [-text #rrggbb]
                   [-font "Family, Family"] [-radius 0-24] [-logo FILE] [-powered-by=false]
  inkless apps rotate-key [APP_ID]
  inkless apps rotate-secret [-overlap 24h] [APP_ID]
  inkless keys root -out root.key
  inkless keys add -root root.key -list keys.json -kid KID (-key URL | -public pub.pem) [-overlap 24h]
  inkless keys compromise -root root.key -list keys.json -kid KID [-at RFC3339]
  inkless keys csr -key URL -cn NAME
  inkless keys publish [-list keys.json] [-chain seal-chain.pem] [-seal-ca FILE] [-tsa-ca FILE]
  inkless keys trust -out DIR
  inkless api get REQUEST_ID
  inkless api list [-since RFC3339] [-cursor C]
  inkless api artifact -out FILE REQUEST_ID final.pdf|evidence.zip
  inkless api deliveries
  inkless api revoke -reason TEXT REQUEST_ID
  inkless blobs gc [-older-than 24h] [-dry-run]

dev runs a development server with a ready-made app and a sample document,
keeping its data in .inkless/ unless INKLESS_DATABASE_URL or
INKLESS_BLOB_URL say otherwise. -origin (default http://localhost:3000)
sets where signers may return to; -webhook-url where events are sent. The
app's settings are written to .inkless/dev.env, which the api and apps
commands and the Go client read when the environment doesn't set them; an
apps command without APP_ID uses its INKLESS_APP_ID.

Configuration is read from the environment; see docs/operations.md. serve
needs the production settings; without them, run dev. apps, keys trust and
doctor use INKLESS_DATABASE_URL (and doctor INKLESS_BLOB_URL), or what dev
created in .inkless/ when unset and no inkless.db is here (otherwise
sqlite:inkless.db). keys publish and blobs gc use only the variables or
their defaults.
api calls a running server at INKLESS_API_URL (default http://127.0.0.1:8080)
with INKLESS_API_KEY and prints JSON.

verify checks an evidence package (.zip) or a sealed PDF:
  -root THUMBPRINT  pinned key-list root (RFC 7638 SHA-256 thumbprint, base64url)
  -keys FILE        additional signed key list, e.g. a newer keys.json (repeatable)
  -seal-ca FILE     PEM trust anchors for the seal certificate
  -tsa-ca FILE      PEM trust anchors for timestamp authorities
  -json             print the report as JSON
Exit status: 0 when no check failed, 1 when any check failed, 2 on usage errors.

merge concatenates PDFs in order into one that passes the upload checks.

doctor starts like serve, without listening, and checks the database,
document store, signing keys, timestamp authority, mail relay, webhook queue
and public URL. Like serve, it updates the database to its own version.
Exit status: 1 when any check failed.
`

const maxInput = 256 << 20

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type usageError string

func (u usageError) Error() string { return string(u) }

var (
	errUsage       = usageError("")
	errCheckFailed = errors.New("verification failed")
)

func emit(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	return fs
}

func run(args []string, stdout, stderr io.Writer) int {
	err := dispatch(args, stdout, stderr)
	var ue usageError
	switch {
	case errors.As(err, &ue) || errors.Is(err, flag.ErrHelp):
		if ue != "" {
			emit(stderr, "inkless: %s\n", ue)
		}
		emit(stderr, "%s", usage)
		return 2
	case errors.Is(err, errCheckFailed):
		return 1
	case err != nil:
		emit(stderr, "inkless: %v\n", err)
		return 1
	}
	return 0
}

func dispatch(args []string, stdout, stderr io.Writer) error {
	switch {
	case len(args) > 0 && args[0] == "merge":
		return runMerge(args[1:], stderr)
	case len(args) > 0 && args[0] == "verify":
		return runVerify(args[1:], stdout, stderr)
	case len(args) == 1 && args[0] == "serve":
		return runServe(stderr, nil)
	case len(args) > 0 && args[0] == "dev":
		return runDev(args[1:], stdout, stderr)
	case len(args) == 1 && args[0] == "version":
		if _, err := fmt.Fprintln(stdout, version); err != nil {
			return fmt.Errorf("write version: %w", err)
		}
		return nil
	case len(args) == 1 && args[0] == "doctor":
		return runDoctor(stdout)
	case len(args) == 1 && args[0] == "healthcheck":
		return runHealthcheck()
	case len(args) > 1 && args[0] == "apps":
		return runApps(args[1], args[2:], stdout, stderr)
	case len(args) > 1 && args[0] == "api":
		return runAPI(args[1], args[2:], stdout, stderr)
	case len(args) > 1 && args[0] == "keys":
		return runKeys(args[1], args[2:], stdout, stderr)
	case len(args) > 1 && args[0] == "blobs":
		return runBlobs(args[1], args[2:], stdout, stderr)
	}
	return errUsage
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("verify", stderr)
	var opts verify.Options
	var keys multi
	var sealCA, tsaCA string
	var asJSON bool
	fs.StringVar(&opts.KeyListRoot, "root", "", "")
	fs.Var(&keys, "keys", "")
	fs.StringVar(&sealCA, "seal-ca", "", "")
	fs.StringVar(&tsaCA, "tsa-ca", "", "")
	fs.BoolVar(&asJSON, "json", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return errUsage
	}
	for _, k := range keys {
		b, err := readFile(k)
		if err != nil {
			return usageError(err.Error())
		}
		opts.KeyLists = append(opts.KeyLists, b)
	}
	var err error
	if opts.SealRoots, err = loadPool(sealCA); err != nil {
		return usageError(err.Error())
	}
	if opts.TSARoots, err = loadPool(tsaCA); err != nil {
		return usageError(err.Error())
	}
	data, err := readFile(fs.Arg(0))
	if err != nil {
		return usageError(err.Error())
	}

	var r *verify.Report
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		r = verify.PDF(data, opts)
	} else {
		r = verify.Package(data, opts)
	}
	if asJSON {
		err = printJSON(stdout, r)
	} else {
		err = r.WriteText(stdout)
	}
	if err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	if r.Failed() {
		return errCheckFailed
	}
	return nil
}

func runMerge(args []string, stderr io.Writer) error {
	fs := newFlagSet("merge", stderr)
	out := fs.String("out", "", "")
	if err := fs.Parse(args); err != nil || *out == "" || fs.NArg() < 2 {
		return errUsage
	}
	parts := make([][]byte, fs.NArg())
	for i, path := range fs.Args() {
		b, err := readFile(path)
		if err != nil {
			return err
		}
		parts[i] = b
	}
	b, _, err := pdf.Merge(context.Background(), parts, pdf.DefaultLimits)
	if err != nil {
		return fmt.Errorf("merge: %w", err)
	}
	return writeFile(*out, b)
}

func writeFile(path string, b []byte) error {
	if err := os.WriteFile(path, b, 0o600); err != nil { //nolint:gosec // path is an operator-supplied CLI argument
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // path is an operator-supplied CLI argument
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(b) > maxInput {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxInput)
	}
	return b, nil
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
