// Package signer holds the service's signing keys behind crypto.Signer.
// The file signer reads PEM keys from a directory and is for development
// only; KMS signers arrive in I3.
package signer

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/devpki"
)

// Keys is everything the service signs with, plus the public trust data it
// serves and uses for POST /v1/verify.
type Keys struct {
	Seal        crypto.Signer
	SealChain   []*x509.Certificate
	Evidence    crypto.Signer
	EvidenceKID string
	// KeyList is the signed key list served at /.well-known/inkless/keys.json.
	KeyList        []byte
	RootThumbprint string
	SealRoots      *x509.CertPool
	TSARoots       *x509.CertPool
	// DevTSA is set only for development key directories.
	DevTSA *devpki.Cert
}

const devKID = "dev-evidence-1"

var (
	ErrProduction = errors.New("signer: the file signer refuses to run in production")
	ErrKeysExist  = errors.New("signer: directory already holds keys")
)

// LoadDir loads development keys written by InitDevDir.
func LoadDir(dir string, production bool) (*Keys, error) {
	if production {
		return nil, ErrProduction
	}
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	key := func(name string) (crypto.Signer, error) {
		b, err := read(name)
		if err != nil {
			return nil, err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM block", name)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return k.(crypto.Signer), nil
	}
	cert := func(name string) (*x509.Certificate, error) {
		b, err := read(name)
		if err != nil {
			return nil, err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM block", name)
		}
		return x509.ParseCertificate(blk.Bytes)
	}

	var k Keys
	var err error
	var sealCert, sealCA, tsaCert, tsaCA *x509.Certificate
	var tsaKey crypto.Signer
	for _, step := range []func() error{
		func() (e error) { k.Seal, e = key("seal.key"); return },
		func() (e error) { sealCert, e = cert("seal.crt"); return },
		func() (e error) { sealCA, e = cert("seal-ca.pem"); return },
		func() (e error) { k.Evidence, e = key("evidence.key"); return },
		func() (e error) { k.KeyList, e = read("keys.json"); return },
		func() (e error) { tsaKey, e = key("tsa.key"); return },
		func() (e error) { tsaCert, e = cert("tsa.crt"); return },
		func() (e error) { tsaCA, e = cert("tsa-ca.pem"); return },
	} {
		if err = step(); err != nil {
			return nil, err
		}
	}
	if _, k.RootThumbprint, err = evidence.ParseKeyList(k.KeyList); err != nil {
		return nil, fmt.Errorf("keys.json: %w", err)
	}
	k.EvidenceKID = devKID
	k.SealChain = []*x509.Certificate{sealCert}
	k.SealRoots, k.TSARoots = x509.NewCertPool(), x509.NewCertPool()
	k.SealRoots.AddCert(sealCA)
	k.TSARoots.AddCert(tsaCA)
	k.DevTSA = &devpki.Cert{Cert: tsaCert, Key: tsaKey}
	return &k, nil
}

// DevKeys builds in-memory keys from a development PKI.
func DevKeys(pki *devpki.Set, now time.Time) (*Keys, error) {
	keyList, err := evidence.SignKeyList(pki.KeyListRoot, evidence.KeyList{
		IssuedAt: now,
		Keys: []evidence.Key{{
			KID: devKID, Alg: string(jose.ES256), PublicKey: jose.JSONWebKey{Key: pki.EvidenceKey.Public()},
			NotBefore: now.Add(-time.Hour), Status: evidence.KeyActive,
		}},
	})
	if err != nil {
		return nil, err
	}
	tp, err := evidence.Thumbprint(pki.KeyListRoot.Public())
	if err != nil {
		return nil, err
	}
	k := &Keys{
		Seal: pki.Seal.Key, SealChain: []*x509.Certificate{pki.Seal.Cert},
		Evidence: pki.EvidenceKey, EvidenceKID: devKID,
		KeyList: keyList, RootThumbprint: tp,
		SealRoots: x509.NewCertPool(), TSARoots: x509.NewCertPool(),
		DevTSA: &pki.TSA,
	}
	k.SealRoots.AddCert(pki.SealRoot.Cert)
	k.TSARoots.AddCert(pki.TSARoot.Cert)
	return k, nil
}

// InitDevDir writes a fresh development key set to dir, refusing to
// overwrite an existing one. The key-list root private key is discarded.
func InitDevDir(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "keys.json")); err == nil {
		return ErrKeysExist
	}
	pki, err := devpki.New(time.Now())
	if err != nil {
		return err
	}
	k, err := DevKeys(pki, time.Now().UTC())
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"keys.json":   k.KeyList,
		"root.txt":    []byte(k.RootThumbprint + "\n"),
		"seal.crt":    certPEM(pki.Seal.Cert),
		"seal-ca.pem": certPEM(pki.SealRoot.Cert),
		"tsa.crt":     certPEM(pki.TSA.Cert),
		"tsa-ca.pem":  certPEM(pki.TSARoot.Cert),
	}
	for name, k := range map[string]crypto.Signer{"seal.key": pki.Seal.Key, "evidence.key": pki.EvidenceKey, "tsa.key": pki.TSA.Key} {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		files[name] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for name, b := range files {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".key") {
			mode = 0o600
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, mode); err != nil {
			return err
		}
	}
	return nil
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
