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
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"sync"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/sign"
)

// Reason is the signature reason recorded in English seals.
const Reason = "Inkless sealed this PDF so you can check for changes. See evidence.zip for the signing record."

// Options configures Seal.
type Options struct {
	// Signer holds the private key of Chain[0]. It signs once per seal, and
	// again if the timestamp token outgrows the space reserved for it.
	Signer crypto.Signer
	// Chain is the seal certificate followed by its intermediates.
	Chain []*x509.Certificate
	// TSAURL is the RFC 3161 endpoint that timestamps the signature.
	TSAURL string
	// At is the signing time recorded in the signature dictionary.
	At     time.Time
	Locale string
	// Summary, if set, is added as a final page; the first line is its title.
	Summary  []string
	Drawings map[int][][][]int
	Fields   []Field
}

// Seal returns original followed by an incremental update carrying the
// summary page and the seal, so the first len(original) bytes of the result
// equal original. original must have passed pdf.Inspect, whose byte-level
// scan guards the PDF parser against hostile structure.
func Seal(ctx context.Context, original []byte, o Options) ([]byte, error) { //nolint:gocritic // exported API; callers pass Options by value
	if len(o.Chain) == 0 || o.Signer == nil || o.TSAURL == "" {
		return nil, errors.New("seal: signer, chain and TSA URL are required")
	}
	return apply(ctx, original, &o)
}

// Check reports whether original can be sealed with a summary page, using a
// throwaway key and no timestamp. Run it when a document is uploaded.
func Check(ctx context.Context, original []byte, fields ...Field) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("seal: unsupported PDF structure")
		}
	}()
	k, err := throwaway()
	if err != nil {
		return err
	}
	_, err = apply(ctx, original, &Options{Signer: k.key, Chain: []*x509.Certificate{k.cert}, At: time.Now(), Summary: []string{"check"}, Fields: fields})
	return err
}

// timestamper moves a user and password out of the TSA URL, because pdfsign
// quotes the URL in its errors and those reach the logs.
func timestamper(raw string) sign.TSA {
	u, err := url.Parse(raw)
	if err != nil {
		return sign.TSA{URL: raw}
	}
	name := u.User.Username()
	password, _ := u.User.Password()
	if name == "" || password == "" {
		return sign.TSA{URL: raw}
	}
	u.User = nil
	return sign.TSA{URL: u.String(), Username: name, Password: password}
}

// byteRangePlaceholder is the text pdfsign later replaces with the real byte
// range, wherever it first occurs in the output.
const byteRangePlaceholder = "/ByteRange[0 ********** ********** **********]"

func apply(ctx context.Context, original []byte, o *Options) ([]byte, error) {
	if bytes.Contains(original, []byte(byteRangePlaceholder)) {
		return nil, errors.New("seal: the document contains the signature placeholder")
	}
	reason := Reason
	if o.Locale == "pt-PT" {
		reason = "A Inkless aplicou um selo a este PDF para poder verificar se houve alterações. Consulte o registo das assinaturas em evidence.zip."
	}
	rdr, err := pdf.NewReader(bytes.NewReader(original), int64(len(original)))
	if err != nil {
		return nil, fmt.Errorf("seal: read pdf: %w", err)
	}
	data := sign.SignData{
		Signature: sign.SignDataSignature{
			CertType:   sign.CertificationSignature,
			DocMDPPerm: sign.DoNotAllowAnyChangesPerms,
			Info: sign.SignDataSignatureInfo{
				Name:   o.Chain[0].Subject.CommonName,
				Reason: reason,
				Date:   o.At,
			},
		},
		Signer:            o.Signer,
		DigestAlgorithm:   crypto.SHA256,
		Certificate:       o.Chain[0],
		CertificateChains: [][]*x509.Certificate{o.Chain},
		TSA:               timestamper(o.TSAURL),
		SubFilter:         sign.SubFilterETSICAdESDetached,
		Context:           ctx,
	}
	summary := summaryPage(o.Summary, o.Drawings)
	data.PreSignCallback = func(c *sign.SignContext) error {
		if fieldErr := placeFields(c, o.Fields); fieldErr != nil {
			return fieldErr
		}
		if len(o.Summary) == 0 {
			return nil
		}
		return summary(c)
	}
	var out bytes.Buffer
	//nolint:staticcheck // The builder API that replaces it has no pre-sign hook for the summary page and the larger signature slot (ADR 0001).
	if err = sign.SignWithData(bytes.NewReader(original), &out, rdr, int64(len(original)), data); err != nil {
		// pdfsign quotes a failed timestamp response in full, up to 64 KiB.
		msg := err.Error()
		return nil, fmt.Errorf("seal: sign pdf: %s", msg[:min(len(msg), 300)])
	}
	return out.Bytes(), nil
}

type checkKey struct {
	key  crypto.Signer
	cert *x509.Certificate
}

var throwaway = sync.OnceValues(func() (checkKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return checkKey{}, fmt.Errorf("seal: generate check key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "check"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		return checkKey{}, fmt.Errorf("seal: create check certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return checkKey{}, fmt.Errorf("seal: parse check certificate: %w", err)
	}
	return checkKey{k, cert}, nil
})
