package seal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"

	"github.com/edgar4/inkless/internal/tsa"
)

var (
	oidData         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDgst  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigCertV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSigTimeStamp = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidSHA256       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidECDSASHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidRSASHA256    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
)

const (
	pdfSubFilterOld = "/SubFilter /adbe.pkcs7.detached"
	pdfSubFilterNew = "/SubFilter /ETSI.CAdES.detached"
	tsaTokenBudget  = 9000
	tsaHexBudget    = uint32(2 * tsaTokenBudget)
)

var byteRangeRE = regexp.MustCompile(`/ByteRange ?\[(\d+) +(\d+) +(\d+) +(\d+) *\]`)

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type issuerSerial struct {
	Issuer []asn1.RawValue
	Serial *big.Int
}

type essCertIDv2 struct {
	CertHash     []byte
	IssuerSerial issuerSerial
}

type signingCertificateV2 struct{ Certs []essCertIDv2 }

type signerInfo struct {
	Version     int
	SID         struct{ Issuer, Serial asn1.RawValue }
	DigestAlg   pkix.AlgorithmIdentifier
	SignedAttrs asn1.RawValue
	SigAlg      pkix.AlgorithmIdentifier
	Signature   []byte
	Unsigned    asn1.RawValue `asn1:"optional"`
}

type signedData struct {
	Version    int
	DigestAlgs []pkix.AlgorithmIdentifier `asn1:"set"`
	Encap      struct{ Type asn1.ObjectIdentifier }
	Certs      asn1.RawValue
	Signers    []signerInfo `asn1:"set"`
}

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue
}

// placeholderSigner stands in for the real key during pdfsign's own pass,
// whose CMS is discarded, so the key signs once.
type placeholderSigner struct{ crypto.Signer }

func (placeholderSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return make([]byte, 64), nil
}

func marshal(v any) ([]byte, error) {
	b, err := asn1.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("seal: encode asn1: %w", err)
	}
	return b, nil
}

func raw(v any) (asn1.RawValue, error) {
	b, err := marshal(v)
	return asn1.RawValue{FullBytes: b}, err
}

func newAttribute(oid asn1.ObjectIdentifier, v any) ([]byte, error) {
	rv, err := raw(v)
	if err != nil {
		return nil, err
	}
	return marshal(attribute{oid, []asn1.RawValue{rv}})
}

// cades rewrites the signature of a PDF produced by pdfsign into a PAdES
// baseline B-T CMS: SubFilter ETSI.CAdES.detached, no signing-time, and the
// RFC 3161 token over the signature value as an unsigned attribute.
func cades(ctx context.Context, pdf []byte, o *Options) ([]byte, error) {
	i := bytes.LastIndex(pdf, []byte(pdfSubFilterOld))
	m := byteRangeRE.FindAllSubmatchIndex(pdf, -1)
	if i < 0 || len(m) == 0 {
		return nil, errors.New("seal: signature dictionary not found")
	}
	var br [4]int
	for j := range br {
		s := m[len(m)-1][2*j+2 : 2*j+4]
		n, err := strconv.Atoi(string(pdf[s[0]:s[1]]))
		if err != nil {
			return nil, fmt.Errorf("seal: parse byte range: %w", err)
		}
		br[j] = n
	}
	copy(pdf[i:], pdfSubFilterNew)

	h := sha256.New()
	h.Write(pdf[br[0] : br[0]+br[1]])
	h.Write(pdf[br[2] : br[2]+br[3]])
	cms, err := buildCMS(ctx, h.Sum(nil), o)
	if err != nil {
		return nil, err
	}
	hexCMS := hex.EncodeToString(cms)
	slot := br[2] - br[1] - 2
	if len(hexCMS) > slot {
		return nil, fmt.Errorf("seal: signature (%d hex bytes) exceeds reserved %d", len(hexCMS), slot)
	}
	copy(pdf[br[1]+1:], hexCMS)
	for j := br[1] + 1 + len(hexCMS); j < br[2]-1; j++ {
		pdf[j] = '0'
	}
	return pdf, nil
}

func buildCMS(ctx context.Context, digest []byte, o *Options) ([]byte, error) {
	cert := o.Chain[0]
	certHash := sha256.Sum256(cert.Raw)
	ess, err := marshal(signingCertificateV2{[]essCertIDv2{{
		CertHash: certHash[:],
		IssuerSerial: issuerSerial{
			[]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: cert.RawIssuer}},
			cert.SerialNumber,
		},
	}}})
	if err != nil {
		return nil, err
	}
	var attrs [][]byte
	for _, a := range []struct {
		oid asn1.ObjectIdentifier
		v   any
	}{
		{oidContentType, oidData},
		{oidMessageDgst, digest},
		{oidSigCertV2, asn1.RawValue{FullBytes: ess}},
	} {
		b, attrErr := newAttribute(a.oid, a.v)
		if attrErr != nil {
			return nil, attrErr
		}
		attrs = append(attrs, b)
	}
	slices.SortFunc(attrs, bytes.Compare)
	body := bytes.Join(attrs, nil)
	signedSet, err := marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: body})
	if err != nil {
		return nil, err
	}

	sigAlg := pkix.AlgorithmIdentifier{}
	switch cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		sigAlg.Algorithm = oidECDSASHA256
	case *rsa.PublicKey:
		sigAlg = pkix.AlgorithmIdentifier{Algorithm: oidRSASHA256, Parameters: asn1.NullRawValue}
	default:
		return nil, errors.New("seal: unsupported key type")
	}
	sum := sha256.Sum256(signedSet)
	sig, err := o.Signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("seal: sign cms attributes: %w", err)
	}

	si := signerInfo{
		Version:     1,
		DigestAlg:   pkix.AlgorithmIdentifier{Algorithm: oidSHA256},
		SignedAttrs: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: body},
		SigAlg:      sigAlg,
		Signature:   sig,
	}
	si.SID.Issuer = asn1.RawValue{FullBytes: cert.RawIssuer}
	if si.SID.Serial, err = raw(cert.SerialNumber); err != nil {
		return nil, err
	}
	if o.TSAURL != "" {
		var token, attr []byte
		if token, err = (&tsa.Client{URL: o.TSAURL}).Timestamp(ctx, sig); err != nil {
			return nil, fmt.Errorf("seal: signature timestamp: %w", err)
		}
		if attr, err = newAttribute(oidSigTimeStamp, asn1.RawValue{FullBytes: token}); err != nil {
			return nil, err
		}
		si.Unsigned = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: attr}
	}

	var certs []byte
	for _, c := range o.Chain {
		certs = append(certs, c.Raw...)
	}
	sd := signedData{
		Version:    1,
		DigestAlgs: []pkix.AlgorithmIdentifier{{Algorithm: oidSHA256}},
		Certs:      asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certs},
		Signers:    []signerInfo{si},
	}
	sd.Encap.Type = oidData
	inner, err := marshal(sd)
	if err != nil {
		return nil, err
	}
	return marshal(contentInfo{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}})
}
