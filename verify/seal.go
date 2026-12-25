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
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

var (
	oidTimeStampToken       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
	oidSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSHA256               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDocumentSigning      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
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
	_, _ = h.Write(message)
	if !bytes.Equal(h.Sum(nil), ts.HashedMessage) {
		return Failed, ts.Time, "imprint does not match"
	}
	if roots == nil {
		return Indeterminate, ts.Time, fmt.Sprintf("The timestamp matches at %s. Supply a trusted certificate for the timestamp authority to verify its source.", fmtTime(ts.Time))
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
	return Passed, ts.Time, fmt.Sprintf("Timestamp issued at %s by %q.", fmtTime(ts.Time), tsaCert.Subject.CommonName)
}

var byteRangePattern = regexp.MustCompile(`/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]`)

// maxSealCandidates bounds how many /ByteRange entries are tried, last first,
// so a file full of them cannot make verification decode its gap each time.
const maxSealCandidates = 8

// byteRanges returns every /ByteRange array in data. The PDF is not parsed:
// a parser would add attack surface, and the digests and signatures that
// decide integrity are computed over data itself, so a misleading entry can
// only make verification fail.
func byteRanges(data []byte) [][]int64 {
	var out [][]int64
	for _, m := range byteRangePattern.FindAllSubmatch(data, -1) {
		br := make([]int64, 4)
		ok := true
		for i := range br {
			var err error
			if br[i], err = strconv.ParseInt(string(m[i+1]), 10, 64); err != nil {
				ok = false
			}
		}
		if ok {
			out = append(out, br)
		}
	}
	return out
}

// checkSeal returns the seal check and, for PDF-only verification, a document
// integrity check derived from the seal's byte range and message digest. keys
// binds the seal key to a key-list entry.
func checkSeal(data []byte, opts *Options, extra []*x509.Certificate, keys keyList) (seal, integrity Check) {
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
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		return sfail("not a PDF"), check(CheckDocument, Failed, "unparseable PDF")
	}
	candidates := byteRanges(data)
	if len(candidates) == 0 {
		return sfail("no signature"), check(CheckDocument, Indeterminate, "no seal or evidence to check integrity against")
	}
	size := int64(len(data))
	var p7 *pkcs7.PKCS7
	var failSeal, failDoc Check
	covering := 0
	for i := len(candidates) - 1; i >= 0 && covering < maxSealCandidates; i-- {
		br := candidates[i]
		if br[2] > size || br[3] != size-br[2] {
			continue
		}
		covering++
		var s, d Check
		if p7, s, d = openSeal(data, br); p7 != nil {
			break
		}
		if covering == 1 {
			failSeal, failDoc = s, d
		}
	}
	if covering == 0 {
		return sfail("no signature covers the end of the file"), check(CheckDocument, Failed, "bytes were added after the last signature")
	}
	if p7 == nil {
		return failSeal, failDoc
	}
	integrity = check(CheckDocument, Passed, "The seal covers the entire PDF and the file matches it. Supply evidence.zip to compare it with the original.")

	signer := p7.GetOnlySigner()
	if signer == nil {
		return sfail("CMS must have exactly one signer"), integrity
	}
	if err := checkSigningCertV2(p7, signer); err != nil {
		return sfail("%v", err), integrity
	}
	if err := checkSealUsage(signer); err != nil {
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
		return check(CheckSeal, Indeterminate, "The signature matches the certificate for %q. Supply a trusted root certificate to verify the seal.", signer.Subject.CommonName), integrity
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
	bindStatus, bindWhy := bindSealKey(signer, keys, tsTime, tsStatus == Passed)
	if bindStatus == Failed {
		return sfail("%s", bindWhy), integrity
	}
	status := bindStatus
	if tsStatus == Indeterminate {
		status = Indeterminate
	}
	return check(CheckSeal, status, "The seal certificate for %q is trusted. %s %s", signer.Subject.CommonName, tsWhy, bindWhy), integrity
}

// openSeal checks one ByteRange candidate: the gap must be exactly the hex
// Contents of a CMS signature whose message digest matches the rest of the
// file. It returns the CMS, or nil and the checks to report.
func openSeal(data []byte, br []int64) (p7 *pkcs7.PKCS7, seal, doc Check) {
	fail := func(s, d Check) (*pkcs7.PKCS7, Check, Check) { return nil, s, d }
	sfail := func(f string, a ...any) Check { return check(CheckSeal, Failed, f, a...) }
	if br[0] != 0 || br[1] <= 0 || br[2] <= br[1]+1 {
		return fail(sfail("malformed ByteRange"), check(CheckDocument, Failed, "malformed ByteRange"))
	}
	hole := data[br[1]:br[2]]
	if hole[0] != '<' || hole[len(hole)-1] != '>' {
		return fail(sfail("ByteRange gap is not exactly the signature Contents"), check(CheckDocument, Failed, "ByteRange leaves unsigned bytes"))
	}
	contents, err := hex.DecodeString(string(hole[1 : len(hole)-1]))
	if err != nil {
		return fail(sfail("ByteRange gap is not exactly the signature Contents"), check(CheckDocument, Failed, "ByteRange leaves unsigned bytes"))
	}
	p7, err = pkcs7.Parse(contents)
	if err != nil {
		return fail(sfail("unparseable CMS signature: %v", err), check(CheckDocument, Indeterminate, "seal unreadable"))
	}
	p7.Content = append(append([]byte{}, data[:br[1]]...), data[br[2]:]...)
	if err := p7.Verify(); err != nil {
		var mm *pkcs7.MessageDigestMismatchError
		if errors.As(err, &mm) {
			return fail(sfail("signed bytes were modified"), check(CheckDocument, Failed, "signed bytes do not match the seal's message digest"))
		}
		return fail(sfail("CMS signature invalid: %v", err), check(CheckDocument, Indeterminate, "seal signature invalid"))
	}
	return p7, Check{}, Check{}
}

// checkSealUsage requires a certificate meant for signing documents: key
// usage digitalSignature or contentCommitment, and, if it names extended key
// usages, documentSigning (or anyExtendedKeyUsage).
func checkSealUsage(c *x509.Certificate) error {
	if c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return errors.New("seal certificate key usage allows neither digitalSignature nor contentCommitment")
	}
	if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 {
		return nil
	}
	if slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) || slices.ContainsFunc(c.UnknownExtKeyUsage, oidDocumentSigning.Equal) {
		return nil
	}
	return errors.New("seal certificate is not valid for document signing")
}

// bindSealKey ties the seal certificate's public key to a key-list entry that
// is valid at the signature timestamp. timeTrusted is false when the
// timestamp token itself was not verified against TSA anchors.
func bindSealKey(signer *x509.Certificate, keys keyList, at time.Time, timeTrusted bool) (status Status, reason string) {
	switch {
	case errors.Is(keys.err, errNoKeyList):
		return Passed, "Without a key list, Inkless cannot tell if the seal key was reported as compromised."
	case keys.err != nil:
		return Indeterminate, fmt.Sprintf("Inkless could not check the seal key against the key list. %v", keys.err)
	case !keys.trusted:
		return Indeterminate, "Supply a trusted root key to verify the key list."
	}
	pub, ok := signer.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return Indeterminate, "Inkless cannot check this type of seal key against the key list."
	}
	for i := range keys.list.Keys {
		k := &keys.list.Keys[i]
		if !k.PublicKey.Valid() || !pub.Equal(k.PublicKey.Public().Key) {
			continue
		}
		if err := k.ValidAt(at); err != nil {
			return Failed, "seal key: " + err.Error()
		}
		if !timeTrusted && k.CompromisedAt != nil {
			return Indeterminate, fmt.Sprintf("The key list marks seal key %q as compromised. No trusted timestamp shows whether the seal came first.", k.KID)
		}
		return Passed, fmt.Sprintf("The seal matches key %q in the key list.", k.KID)
	}
	return Indeterminate, "The key list does not include the seal key."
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
