package verify

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

var (
	oidTimeStampToken       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSHA256               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
)

// checkToken verifies an RFC 3161 token over message. The returned time is
// the token's genTime whenever the token itself is cryptographically valid.
func checkToken(token, message []byte, roots *x509.CertPool) (Status, time.Time, string) {
	p7, err := pkcs7.Parse(token)
	if err != nil {
		return Failed, time.Time{}, fmt.Sprintf("unparseable token: %v", err)
	}
	tsaCert := p7.GetOnlySigner()
	if tsaCert == nil {
		return Failed, time.Time{}, "token carries no TSA certificate"
	}
	ts, err := timestamp.Parse(token)
	if err != nil {
		return Failed, time.Time{}, fmt.Sprintf("invalid token signature: %v", err)
	}
	switch ts.HashAlgorithm {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return Failed, ts.Time, "token uses an unsupported hash algorithm"
	}
	h := ts.HashAlgorithm.New()
	h.Write(message)
	if !bytes.Equal(h.Sum(nil), ts.HashedMessage) {
		return Failed, ts.Time, "imprint does not match"
	}
	if roots == nil {
		return Indeterminate, ts.Time, fmt.Sprintf("valid at %s, but no TSA trust anchors configured", fmtTime(ts.Time))
	}
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	if _, err := tsaCert.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: ts.Time,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return Failed, ts.Time, fmt.Sprintf("TSA certificate %q not trusted: %v", tsaCert.Subject.CommonName, err)
	}
	return Passed, ts.Time, fmt.Sprintf("genTime %s by %q", fmtTime(ts.Time), tsaCert.Subject.CommonName)
}

type sigField struct {
	byteRange []int64
}

// checkSeal returns the seal check and, for PDF-only verification, a document
// integrity check derived from the seal's byte range and message digest.
func checkSeal(data []byte, opts Options, extra []*x509.Certificate) (seal, integrity Check) {
	defer func() {
		if r := recover(); r != nil {
			seal = check(CheckSeal, Failed, "unparseable PDF: %v", r)
			integrity = check(CheckDocument, Failed, "unparseable PDF")
		}
	}()
	sfail := func(f string, a ...any) Check { return check(CheckSeal, Failed, f, a...) }
	if data == nil {
		return sfail("final.pdf missing"), check(CheckDocument, Failed, "final.pdf missing")
	}
	size := int64(len(data))
	rdr, err := pdf.NewReader(bytes.NewReader(data), size)
	if err != nil {
		return sfail("unparseable PDF: %v", err), check(CheckDocument, Failed, "unparseable PDF")
	}
	sigs := signatureFields(rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields"), 0)
	if len(sigs) == 0 {
		return sfail("no signature"), check(CheckDocument, Indeterminate, "no seal or evidence to check integrity against")
	}
	var br []int64
	for _, s := range sigs {
		if len(s.byteRange) == 4 && s.byteRange[2]+s.byteRange[3] == size {
			br = s.byteRange
		}
	}
	if br == nil {
		return sfail("no signature covers the end of the file"), check(CheckDocument, Failed, "bytes were added after the last signature")
	}
	if br[0] != 0 || br[1] <= 0 || br[2] <= br[1]+1 || br[3] < 0 {
		return sfail("malformed ByteRange"), check(CheckDocument, Failed, "malformed ByteRange")
	}
	hole := data[br[1]:br[2]]
	contents, err := hex.DecodeString(string(hole[1 : len(hole)-1]))
	if hole[0] != '<' || hole[len(hole)-1] != '>' || err != nil {
		return sfail("ByteRange gap is not exactly the signature Contents"), check(CheckDocument, Failed, "ByteRange leaves unsigned bytes")
	}
	p7, err := pkcs7.Parse(contents)
	if err != nil {
		return sfail("unparseable CMS signature: %v", err), check(CheckDocument, Indeterminate, "seal unreadable")
	}
	p7.Content = append(append([]byte{}, data[:br[1]]...), data[br[2]:]...)
	if err := p7.Verify(); err != nil {
		var mm *pkcs7.MessageDigestMismatchError
		if errors.As(err, &mm) {
			return sfail("signed bytes were modified"), check(CheckDocument, Failed, "signed bytes do not match the seal's message digest")
		}
		return sfail("CMS signature invalid: %v", err), check(CheckDocument, Indeterminate, "seal signature invalid")
	}
	integrity = check(CheckDocument, Passed, "seal covers the whole file and its digest matches (no evidence to compare D0/D1)")

	signer := p7.GetOnlySigner()
	if signer == nil {
		return sfail("CMS must have exactly one signer"), integrity
	}
	if err := checkSigningCertV2(p7, signer); err != nil {
		return sfail("%v", err), integrity
	}
	var token []byte
	for _, a := range p7.Signers[0].UnauthenticatedAttributes {
		if a.Type.Equal(oidTimeStampToken) {
			token = a.Value.Bytes
		}
	}
	if token == nil {
		return sfail("no signature timestamp (B-T requires one)"), integrity
	}
	tsStatus, tsTime, tsWhy := checkToken(token, p7.Signers[0].EncryptedDigest, opts.TSARoots)
	if tsStatus == Failed {
		return sfail("signature timestamp: %s", tsWhy), integrity
	}
	if opts.SealRoots == nil {
		return check(CheckSeal, Indeterminate, "CMS signature by %q valid, but no seal trust anchors configured", signer.Subject.CommonName), integrity
	}
	inter := x509.NewCertPool()
	for _, c := range append(p7.Certificates, extra...) {
		inter.AddCert(c)
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots: opts.SealRoots, Intermediates: inter, CurrentTime: tsTime,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return sfail("seal certificate %q not trusted at %s: %v", signer.Subject.CommonName, fmtTime(tsTime), err), integrity
	}
	if tsStatus == Indeterminate {
		return check(CheckSeal, Indeterminate, "seal by %q chains to a trust anchor; signature timestamp %s", signer.Subject.CommonName, tsWhy), integrity
	}
	return check(CheckSeal, Passed, "sealed by %q (chain trusted); signature timestamp %s", signer.Subject.CommonName, tsWhy), integrity
}

func signatureFields(fields pdf.Value, depth int) []sigField {
	if depth > 8 || fields.Kind() != pdf.Array {
		return nil
	}
	var out []sigField
	for i := 0; i < fields.Len(); i++ {
		f := fields.Index(i)
		if v := f.Key("V"); f.Key("FT").Name() == "Sig" && v.Kind() == pdf.Dict {
			brv := v.Key("ByteRange")
			var br []int64
			for j := 0; j < brv.Len(); j++ {
				br = append(br, brv.Index(j).Int64())
			}
			out = append(out, sigField{byteRange: br})
		}
		out = append(out, signatureFields(f.Key("Kids"), depth+1)...)
	}
	return out
}

type essCertIDv2 struct {
	HashAlgorithm pkix.AlgorithmIdentifier `asn1:"optional"`
	CertHash      []byte
	IssuerSerial  asn1.RawValue `asn1:"optional"`
}

type signingCertificateV2 struct {
	Certs    []essCertIDv2
	Policies asn1.RawValue `asn1:"optional"`
}

func checkSigningCertV2(p7 *pkcs7.PKCS7, signer *x509.Certificate) error {
	var sc signingCertificateV2
	if err := p7.UnmarshalSignedAttribute(oidSigningCertificateV2, &sc); err != nil || len(sc.Certs) == 0 {
		return errors.New("signing-certificate-v2 attribute missing")
	}
	id := sc.Certs[0]
	if len(id.HashAlgorithm.Algorithm) > 0 && !id.HashAlgorithm.Algorithm.Equal(oidSHA256) {
		return errors.New("signing-certificate-v2 uses an unsupported hash")
	}
	sum := sha256.Sum256(signer.Raw)
	if !bytes.Equal(sum[:], id.CertHash) {
		return errors.New("signing-certificate-v2 does not match the signer certificate")
	}
	return nil
}
