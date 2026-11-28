// Package seal applies the Inkless platform seal to a PDF as one incremental
// update: an optional signing summary page and a certification signature
// with an RFC 3161 signature timestamp (PAdES baseline B-T).
package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/sign"
)

const Reason = "Sealed by Inkless: this file and its evidence were issued unchanged. Signer actions are recorded in the evidence package."

type Options struct {
	Signer crypto.Signer
	// Chain is the seal certificate followed by its intermediates.
	Chain  []*x509.Certificate
	TSAURL string
	At     time.Time
	// Summary, if set, is added as a final page; the first line is its title.
	Summary []string
}

// Seal returns original followed by an incremental update carrying the
// summary page and the seal, so the first len(original) bytes of the result
// equal original.
func Seal(ctx context.Context, original []byte, o Options) ([]byte, error) {
	if len(o.Chain) == 0 || o.Signer == nil || o.TSAURL == "" {
		return nil, errors.New("seal: signer, chain and TSA URL are required")
	}
	return apply(ctx, original, o)
}

// Check reports whether original can be sealed with a summary page, using a
// throwaway key and no timestamp. Run it when a document is uploaded.
func Check(original []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("seal: unsupported PDF structure")
		}
	}()
	k, c, err := throwaway()
	if err != nil {
		return err
	}
	_, err = apply(context.Background(), original, Options{Signer: k, Chain: []*x509.Certificate{c}, At: time.Now(), Summary: []string{"check"}})
	return err
}

func apply(ctx context.Context, original []byte, o Options) ([]byte, error) {
	rdr, err := pdf.NewReader(bytes.NewReader(original), int64(len(original)))
	if err != nil {
		return nil, err
	}
	data := sign.SignData{
		Signature: sign.SignDataSignature{
			CertType:   sign.CertificationSignature,
			DocMDPPerm: sign.DoNotAllowAnyChangesPerms,
			Info: sign.SignDataSignatureInfo{
				Name:   o.Chain[0].Subject.CommonName,
				Reason: Reason,
				Date:   o.At,
			},
		},
		Signer:            placeholderSigner{o.Signer},
		DigestAlgorithm:   crypto.SHA256,
		Certificate:       o.Chain[0],
		CertificateChains: [][]*x509.Certificate{o.Chain},
		Context:           ctx,
	}
	summary := summaryPage(o.Summary)
	data.PreSignCallback = func(c *sign.SignContext) error {
		if o.TSAURL != "" {
			c.SignatureMaxLength += uint32(hex.EncodedLen(tsaTokenBudget))
		}
		if len(o.Summary) == 0 {
			return nil
		}
		return summary(c)
	}
	var out bytes.Buffer
	if err := sign.SignWithData(bytes.NewReader(original), &out, rdr, int64(len(original)), data); err != nil {
		return nil, err
	}
	return cades(ctx, out.Bytes(), o)
}

var (
	twOnce sync.Once
	twKey  crypto.Signer
	twCert *x509.Certificate
	twErr  error
)

func throwaway() (crypto.Signer, *x509.Certificate, error) {
	twOnce.Do(func() {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			twErr = err
			return
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "check"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			twErr = err
			return
		}
		twKey = k
		twCert, twErr = x509.ParseCertificate(der)
	})
	return twKey, twCert, twErr
}
