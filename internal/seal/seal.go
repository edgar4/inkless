// Package seal applies the Inkless platform seal to a PDF as an incremental
// update: a certification signature with an RFC 3161 signature timestamp.
package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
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
}

// Seal returns original followed by an incremental update carrying the seal,
// so the first len(original) bytes of the result equal original.
func Seal(ctx context.Context, original []byte, o Options) ([]byte, error) {
	if len(o.Chain) == 0 || o.Signer == nil || o.TSAURL == "" {
		return nil, errors.New("seal: signer, chain and TSA URL are required")
	}
	rdr, err := pdf.NewReader(bytes.NewReader(original), int64(len(original)))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = sign.SignWithData(bytes.NewReader(original), &out, rdr, int64(len(original)), sign.SignData{
		Signature: sign.SignDataSignature{
			CertType:   sign.CertificationSignature,
			DocMDPPerm: sign.DoNotAllowAnyChangesPerms,
			Info: sign.SignDataSignatureInfo{
				Name:   o.Chain[0].Subject.CommonName,
				Reason: Reason,
				Date:   o.At,
			},
		},
		Signer:            o.Signer,
		DigestAlgorithm:   crypto.SHA256,
		Certificate:       o.Chain[0],
		CertificateChains: [][]*x509.Certificate{o.Chain},
		TSA:               sign.TSA{URL: o.TSAURL},
		Context:           ctx,
	})
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
