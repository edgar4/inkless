// Package devpki generates ephemeral keys, certificates and a local RFC 3161
// timestamp authority for tests and synthetic fixtures. Nothing it creates is
// persisted or trusted outside the process that created it.
package devpki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/timestamp"
)

var (
	oidDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	devTSAPolicy       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}
)

// Cert is a certificate with its private key.
type Cert struct {
	// Cert is the parsed certificate.
	Cert *x509.Certificate
	// Key is the private key matching Cert.
	Key crypto.Signer
}

// Set is a complete development PKI.
type Set struct {
	// SealRoot is the CA that issued Seal.
	SealRoot Cert
	// Seal is the document-sealing certificate.
	Seal Cert
	// TSARoot is the CA that issued TSA.
	TSARoot Cert
	// TSA is the timestamp authority certificate.
	TSA Cert
	// KeyListRoot signs key lists; verifiers pin its thumbprint.
	KeyListRoot *ecdsa.PrivateKey
	// EvidenceKey signs evidence. It is the same key as Seal.Key, as in production.
	EvidenceKey crypto.Signer
}

// New creates a full development PKI valid from now-1h for one year.
// Every key is P-256, as in production (ADR 0008).
func New(now time.Time) (*Set, error) {
	return NewWithSealKey(now, nil)
}

// NewWithSealKey is New with sealKey as the seal and evidence key, or a new
// key if it is nil.
func NewWithSealKey(now time.Time, sealKey crypto.Signer) (*Set, error) {
	var s Set
	var err error
	nb, na := now.Add(-time.Hour), now.AddDate(1, 0, 0)

	if s.SealRoot, err = newCA("Inkless Dev Seal Root (synthetic)", nb, na); err != nil {
		return nil, err
	}
	if sealKey == nil {
		if sealKey, err = newKey(); err != nil {
			return nil, err
		}
	}
	if s.Seal, err = issue(s.SealRoot, sealKey, &x509.Certificate{
		Subject:            pkix.Name{CommonName: "Inkless Dev Seal (synthetic)", Organization: []string{"Inkless development"}},
		NotBefore:          nb,
		NotAfter:           na,
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidDocumentSigning},
	}); err != nil {
		return nil, err
	}

	if s.TSARoot, err = newCA("Inkless Dev TSA Root (synthetic)", nb, na); err != nil {
		return nil, err
	}
	tsaKey, err := newKey()
	if err != nil {
		return nil, err
	}
	if s.TSA, err = issue(s.TSARoot, tsaKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "Inkless Dev TSA (synthetic)"},
		NotBefore:   nb,
		NotAfter:    na,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return nil, err
	}

	if s.KeyListRoot, err = newKey(); err != nil {
		return nil, err
	}
	s.EvidenceKey = sealKey
	return &s, nil
}

func newKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("devpki: generate key: %w", err)
	}
	return key, nil
}

func newCA(cn string, nb, na time.Time) (Cert, error) {
	key, err := newKey()
	if err != nil {
		return Cert{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             nb,
		NotAfter:              na,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	return create(tmpl, tmpl, key, key)
}

func issue(ca Cert, key crypto.Signer, tmpl *x509.Certificate) (Cert, error) {
	tmpl.SerialNumber = serial()
	return create(tmpl, ca.Cert, key, ca.Key)
}

func create(tmpl, parent *x509.Certificate, key, signer crypto.Signer) (Cert, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		return Cert{}, fmt.Errorf("devpki: create certificate: %w", err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Cert{}, fmt.Errorf("devpki: parse certificate: %w", err)
	}
	return Cert{Cert: c, Key: key}, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// TSAHandler serves RFC 3161 requests signed by the given TSA certificate.
// now supplies genTime, so tests can control it.
func TSAHandler(tsa Cert, now func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, fmt.Sprintf("parse request: %v", err), http.StatusBadRequest)
			return
		}
		ts := timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Time:              now().UTC().Truncate(time.Second),
			Policy:            devTSAPolicy,
			Nonce:             req.Nonce,
			AddTSACertificate: true,
		}
		resp, err := ts.CreateResponseWithOpts(tsa.Cert, tsa.Key, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(resp)
	})
}
