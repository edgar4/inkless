package seal_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pdfsign/verify"

	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/seal"
)

// TestSealSpike is the I0 spike: seal a synthetic PDF with a timestamped CMS
// signature and validate it with pdfsign's verifier (and poppler's pdfsig
// when installed) as independent checks.
func TestSealSpike(t *testing.T) {
	now := time.Now()
	pki, err := devpki.New(now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	defer srv.Close()

	original := fixture.SyntheticPDF("Synthetic agreement for testing.", "No real parties or data.")
	final, err := seal.Seal(context.Background(), original, seal.Options{
		Signer: pki.Seal.Key,
		Chain:  []*x509.Certificate{pki.Seal.Cert},
		TSAURL: srv.URL,
		At:     now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(final, original) {
		t.Fatal("final PDF does not start with the original bytes")
	}

	roots := x509.NewCertPool()
	roots.AddCert(pki.SealRoot.Cert)
	roots.AddCert(pki.TSARoot.Cert)
	opts := verify.DefaultVerifyOptions()
	opts.TrustedRoots = roots
	opts.SkipRevocationCheck = true
	resp, err := verify.VerifyWithOptions(bytes.NewReader(final), int64(len(final)), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Signers) != 1 {
		t.Fatalf("want 1 signature, got %d", len(resp.Signers))
	}
	s := resp.Signers[0]
	if !s.ValidSignature || !s.TrustedIssuer {
		t.Fatalf("signature valid=%v trusted=%v errors=%v", s.ValidSignature, s.TrustedIssuer, s.ValidationErrors)
	}
	if s.TimestampStatus != "valid" || !s.TimestampTrusted {
		t.Fatalf("timestamp status=%q trusted=%v warnings=%v", s.TimestampStatus, s.TimestampTrusted, s.Warnings)
	}

	if _, err := exec.LookPath("pdfsig"); err == nil {
		path := filepath.Join(t.TempDir(), "final.pdf")
		if err := os.WriteFile(path, final, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("pdfsig", "-nocert", path).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Signature is Valid") {
			t.Fatalf("pdfsig: %v\n%s", err, out)
		}
		t.Logf("pdfsig:\n%s", out)
	}
}
