package verify_test

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgar4/inkless/verify"
)

// TestCompatV010RC1 keeps packages produced by v0.1.0-rc.1 verifiable. Its
// development keys used separate seal and evidence keys, so the seal cannot
// be bound to the key list and is indeterminate; nothing may fail.
func TestCompatV010RC1(t *testing.T) {
	dir := filepath.Join("..", "testdata", "compat", "v0.1.0-rc.1")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pool := func(name string) *x509.CertPool {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(read(name)) {
			t.Fatalf("%s: no certificates", name)
		}
		return p
	}
	opts := verify.Options{
		KeyListRoot: strings.TrimSpace(string(read("root.txt"))),
		SealRoots:   pool("seal-ca.pem"),
		TSARoots:    pool("tsa-ca.pem"),
	}
	r := verify.Package(read("evidence.zip"), opts)
	for _, c := range r.Checks {
		want := verify.Passed
		if c.Name == verify.CheckSeal {
			want = verify.Indeterminate
		}
		if c.Status != want {
			t.Errorf("%s: %s (%s), want %s", c.Name, c.Status, c.Reason, want)
		}
	}
}
