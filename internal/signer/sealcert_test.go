package signer

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/internal/devpki"
)

func TestCheckSealCert(t *testing.T) {
	now := time.Now()
	pki, err := devpki.New(now)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pki.SealRoot.Cert)
	tsaRoots := x509.NewCertPool()
	tsaRoots.AddCert(pki.TSARoot.Cert)
	for name, tc := range map[string]struct {
		leaf  *x509.Certificate
		roots *x509.CertPool
		at    time.Time
		want  string
	}{
		"valid":            {pki.Seal.Cert, roots, now, ""},
		"expired":          {pki.Seal.Cert, roots, now.AddDate(2, 0, 0), "not valid now"},
		"other root":       {pki.Seal.Cert, tsaRoots, now, "not valid now"},
		"no roots":         {pki.Seal.Cert, nil, now, "no seal roots"},
		"CA as leaf":       {pki.SealRoot.Cert, roots, now, "CA certificate"},
		"timestamping EKU": {pki.TSA.Cert, tsaRoots, now, "document signing"},
	} {
		err := checkSealCert([]*x509.Certificate{tc.leaf}, tc.roots, tc.at)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
}
