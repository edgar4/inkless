package seal_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/fixture"
	"github.com/edgar4/inkless/internal/seal"
)

func TestSealRSA(t *testing.T) {
	pki, err := devpki.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(devpki.TSAHandler(pki.TSA, time.Now))
	defer srv.Close()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "rsa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	out, err := seal.Seal(context.Background(), fixture.SyntheticPDF("a", "b"), seal.Options{
		Signer: k, Chain: []*x509.Certificate{c}, TSAURL: srv.URL, At: time.Now(), Summary: []string{"s"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertPAdESBT(t, out)
}
