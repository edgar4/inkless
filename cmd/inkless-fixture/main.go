// Command inkless-fixture writes a synthetic evidence package and the public
// trust data needed to verify it. Keys are generated in memory and discarded.
package main

import (
	"context"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
)

func main() {
	out := flag.String("out", "testdata/fixture", "output directory")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintf(os.Stderr, "inkless-fixture: %v\n", err)
		os.Exit(1)
	}
}

func run(dir string) error {
	pki, err := devpki.New(time.Now())
	if err != nil {
		return fmt.Errorf("create pki: %w", err)
	}
	fx, err := fixture.Build(context.Background(), pki, fixture.Faults{})
	if err != nil {
		return fmt.Errorf("build fixture: %w", err)
	}
	if err = os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // fixture output is public synthetic data
		return fmt.Errorf("create output directory: %w", err)
	}
	files := map[string][]byte{
		"evidence.zip": fx.Zip,
		"final.pdf":    fx.Final,
		"root.txt":     []byte(fx.RootThumbprint + "\n"),
		"seal-ca.pem":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.SealRoot.Cert.Raw}),
		"tsa-ca.pem":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.TSARoot.Cert.Raw}),
	}
	for name, b := range files {
		if werr := os.WriteFile(filepath.Join(dir, name), b, 0o644); werr != nil { //nolint:gosec // fixture output is public synthetic data
			return fmt.Errorf("write %s: %w", name, werr)
		}
	}
	fmt.Printf("wrote %s\nverify with:\n  inkless verify -root %s -seal-ca %s -tsa-ca %s %s\n",
		dir, fx.RootThumbprint, filepath.Join(dir, "seal-ca.pem"), filepath.Join(dir, "tsa-ca.pem"), filepath.Join(dir, "evidence.zip"))
	return nil
}
