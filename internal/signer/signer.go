// Package signer holds the service's signing keys behind crypto.Signer and
// the public key material it publishes. Production keys come from a key
// provider selected by URL scheme (OpenKey); development keys are generated on first start and stored in the database.
package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/pack"
	"github.com/edgar4/inkless/storage"
)

// Keys is everything the service signs with, plus the public trust data it
// serves and uses for POST /v1/verify.
type Keys struct {
	// Seal signs the PDF seal; its public key is SealChain[0]'s.
	Seal crypto.Signer
	// SealChain is the seal certificate followed by its intermediates.
	SealChain []*x509.Certificate
	// Evidence signs evidence packages.
	Evidence crypto.Signer
	// EvidenceKID is the key-list ID of Evidence.
	EvidenceKID string
	// KeyList is the signed key list served at /.well-known/inkless/keys.json.
	KeyList []byte
	// RootThumbprint is the thumbprint of the key that signed KeyList.
	RootThumbprint string
	// SealRoots and TSARoots are the trust anchors for the seal and timestamp
	// chains; nil when none are published.
	SealRoots, TSARoots *x509.CertPool
	// DevTSA is set only for development keys.
	DevTSA *devpki.Cert
}

// Published is the public key material stored in the database.
type Published struct {
	// KeyList is the signed key list JSON.
	KeyList []byte
	// SealChain is the PEM seal certificate followed by its intermediates.
	SealChain []byte
	// SealRoots and TSARoots are PEM trust anchors.
	SealRoots, TSARoots []byte
}

const (
	setKeyList   = "key_list"
	setSealChain = "seal_chain"
	setSealRoots = "seal_roots"
	setTSARoots  = "tsa_roots"
	setDev       = "dev_keys"
	setSecret    = "server_secret"
	devKID       = "dev-evidence-1"
)

const maxTxAttempts = 10

func tx(ctx context.Context, st storage.Store, fn func(storage.Tx) error) error {
	var err error
	for range maxTxAttempts {
		if err = st.Tx(ctx, fn); !errors.Is(err, storage.ErrConflict) {
			return err
		}
	}
	return fmt.Errorf("transaction still conflicting after %d attempts: %w", maxTxAttempts, err)
}

// Secret returns the server secret used to hash signing codes, creating it
// on first use.
func Secret(ctx context.Context, st storage.Store) ([]byte, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("generate secret: %w", err)
	}
	var b []byte
	err := tx(ctx, st, func(x storage.Tx) error {
		if _, err := x.InsertSetting(ctx, setSecret, secret); err != nil {
			return err
		}
		var err error
		b, err = x.Setting(ctx, setSecret)
		return err
	})
	return b, err
}

// LoadPublished reads the published key material.
func LoadPublished(ctx context.Context, st storage.Store) (*Published, error) {
	var p Published
	err := tx(ctx, st, func(x storage.Tx) error {
		for name, dst := range map[string]*[]byte{setKeyList: &p.KeyList, setSealChain: &p.SealChain, setSealRoots: &p.SealRoots, setTSARoots: &p.TSARoots} {
			b, err := x.Setting(ctx, name)
			if err != nil && !errors.Is(err, storage.ErrNotFound) {
				return err
			}
			*dst = b
		}
		return nil
	})
	if err == nil && (p.KeyList == nil || p.SealChain == nil) {
		err = errors.New("no key list or seal certificate published; run inkless keys publish")
	}
	return &p, err
}

// Publish validates and stores key material. Nil fields keep their stored
// value; the first seal chain published also sets the seal roots when it
// ends in a self-signed certificate.
func Publish(ctx context.Context, st storage.Store, p *Published) error {
	if p.KeyList != nil {
		if _, _, err := evidence.ParseKeyList(p.KeyList); err != nil {
			return fmt.Errorf("key list: %w", err)
		}
	}
	for name, b := range map[string][]byte{"seal chain": p.SealChain, "seal roots": p.SealRoots, "TSA roots": p.TSARoots} {
		if b != nil {
			if _, err := ParseCerts(b); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	return tx(ctx, st, func(x storage.Tx) error {
		roots := p.SealRoots
		if _, err := x.Setting(ctx, setSealRoots); roots == nil && errors.Is(err, storage.ErrNotFound) {
			roots = selfSigned(p.SealChain)
		}
		for name, b := range map[string][]byte{setKeyList: p.KeyList, setSealChain: p.SealChain, setSealRoots: roots, setTSARoots: p.TSARoots} {
			if b == nil {
				continue
			}
			if err := x.PutSetting(ctx, name, b); err != nil {
				return err
			}
		}
		return nil
	})
}

// selfSigned returns the last certificate of a PEM chain if it signed itself,
// so the first chain published also sets the seal roots.
func selfSigned(chain []byte) []byte {
	certs, _ := ParseCerts(chain)
	if n := len(certs); n > 0 && certs[n-1].CheckSignatureFrom(certs[n-1]) == nil {
		return CertPEM(certs[n-1])
	}
	return nil
}

// Production loads keys for the production signer k: the published seal
// certificate and a key-list entry valid now must both be for k's public key.
// The same key seals PDFs and signs evidence.
func Production(ctx context.Context, st storage.Store, k crypto.Signer) (*Keys, error) {
	p, err := LoadPublished(ctx, st)
	if err != nil {
		return nil, err
	}
	keys, err := fromPublished(p)
	if err != nil {
		return nil, err
	}
	if !SamePublic(keys.SealChain[0].PublicKey, k.Public()) {
		return nil, errors.New("the published seal certificate is not for the signing key")
	}
	if err := checkSealCert(keys.SealChain, keys.SealRoots, time.Now()); err != nil {
		return nil, err
	}
	kl, _, _ := evidence.ParseKeyList(p.KeyList)
	for i := range kl.Keys {
		if e := &kl.Keys[i]; e.ValidAt(time.Now()) == nil && SamePublic(e.PublicKey.Key, k.Public()) {
			keys.EvidenceKID = e.KID
		}
	}
	if keys.EvidenceKID == "" {
		return nil, errors.New("the published key list has no entry valid now for the signing key")
	}
	keys.Seal, keys.Evidence = k, k
	return keys, nil
}

var oidDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}

// checkSealCert applies the verifier's seal certificate rules at startup, so
// an expired or unsuitable certificate is refused before it seals anything.
func checkSealCert(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	leaf := chain[0]
	switch {
	case roots == nil:
		return errors.New("no seal roots are published")
	case leaf.IsCA:
		return errors.New("the seal certificate is a CA certificate")
	case leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0:
		return errors.New("the seal certificate key usage allows neither digitalSignature nor contentCommitment")
	case len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) &&
		!slices.ContainsFunc(leaf.UnknownExtKeyUsage, oidDocumentSigning.Equal):
		return errors.New("the seal certificate is not valid for document signing")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("the seal certificate is not valid now under the published seal roots: %w", err)
	}
	return nil
}

func fromPublished(p *Published) (*Keys, error) {
	_, tp, err := evidence.ParseKeyList(p.KeyList)
	if err != nil {
		return nil, fmt.Errorf("key list: %w", err)
	}
	chain, err := ParseCerts(p.SealChain)
	if err != nil {
		return nil, fmt.Errorf("seal chain: %w", err)
	}
	k := &Keys{KeyList: p.KeyList, RootThumbprint: tp, SealChain: chain}
	if k.SealRoots, err = pool(p.SealRoots); err != nil {
		return nil, err
	}
	if k.TSARoots, err = pool(p.TSARoots); err != nil {
		return nil, err
	}
	return k, nil
}

type devBundle struct {
	SealKey     []byte `json:"seal_key"`
	EvidenceKey []byte `json:"evidence_key"`
	TSAKey      []byte `json:"tsa_key"`
	TSACert     []byte `json:"tsa_cert"`
}

// Dev returns development keys, generating and storing a synthetic key set
// on first use. They must never be used in production.
func Dev(ctx context.Context, st storage.Store) (*Keys, error) {
	if err := initDev(ctx, st); err != nil {
		return nil, err
	}
	var raw []byte
	err := tx(ctx, st, func(x storage.Tx) error {
		var err error
		raw, err = x.Setting(ctx, setDev)
		return err
	})
	if err != nil {
		return nil, err
	}
	var b devBundle
	if err = json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse dev keys: %w", err)
	}
	p, err := LoadPublished(ctx, st)
	if err != nil {
		return nil, err
	}
	k, err := fromPublished(p)
	if err != nil {
		return nil, err
	}
	tsaCert, err := ParseCerts(b.TSACert)
	if err != nil {
		return nil, err
	}
	var tsaKey crypto.Signer
	for _, s := range []struct {
		pem []byte
		dst *crypto.Signer
	}{{b.SealKey, &k.Seal}, {b.EvidenceKey, &k.Evidence}, {b.TSAKey, &tsaKey}} {
		if *s.dst, err = ParseKey(s.pem); err != nil {
			return nil, err
		}
	}
	k.EvidenceKID, k.DevTSA = devKID, &devpki.Cert{Cert: tsaCert[0], Key: tsaKey}
	return k, nil
}

func initDev(ctx context.Context, st storage.Store) error {
	var exists bool
	err := tx(ctx, st, func(x storage.Tx) error {
		_, err := x.Setting(ctx, setDev)
		exists = err == nil
		if errors.Is(err, storage.ErrNotFound) {
			return nil
		}
		return err
	})
	if err != nil || exists {
		return err
	}
	pki, err := devpki.New(time.Now())
	if err != nil {
		return err
	}
	k, err := DevKeys(pki, time.Now().UTC())
	if err != nil {
		return err
	}
	var b devBundle
	for _, s := range []struct {
		key crypto.Signer
		dst *[]byte
	}{{pki.Seal.Key, &b.SealKey}, {pki.EvidenceKey, &b.EvidenceKey}, {pki.TSA.Key, &b.TSAKey}} {
		if *s.dst, err = KeyPEM(s.key); err != nil {
			return err
		}
	}
	b.TSACert = CertPEM(pki.TSA.Cert)
	raw, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("encode dev keys: %w", err)
	}
	return tx(ctx, st, func(x storage.Tx) error {
		for _, name := range []string{setKeyList, setSealChain} {
			if _, err := x.Setting(ctx, name); !errors.Is(err, storage.ErrNotFound) {
				if err != nil {
					return err
				}
				return errors.New("this database holds published production keys; development mode will not replace them. Set INKLESS_SIGNING_KEY or use another database")
			}
		}
		ok, err := x.InsertSetting(ctx, setDev, raw)
		if err != nil || !ok {
			return err
		}
		for name, v := range map[string][]byte{
			setKeyList: k.KeyList, setSealChain: CertPEM(pki.Seal.Cert),
			setSealRoots: CertPEM(pki.SealRoot.Cert), setTSARoots: CertPEM(pki.TSARoot.Cert),
		} {
			if putErr := x.PutSetting(ctx, name, v); putErr != nil {
				return putErr
			}
		}
		return nil
	})
}

// DevKeys builds in-memory keys from a development PKI.
func DevKeys(pki *devpki.Set, now time.Time) (*Keys, error) {
	keyList, err := pack.SignKeyList(pki.KeyListRoot, evidence.KeyList{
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

// SamePublic reports whether two public keys are equal.
func SamePublic(a, b crypto.PublicKey) bool {
	x, err1 := x509.MarshalPKIXPublicKey(a)
	y, err2 := x509.MarshalPKIXPublicKey(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// ParseCerts reads one or more PEM certificates.
func ParseCerts(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificates")
	}
	return out, nil
}

func pool(b []byte) (*x509.CertPool, error) {
	if b == nil {
		return nil, nil
	}
	certs, err := ParseCerts(b)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p, nil
}

// ParseKey reads a PKCS#8 PEM private key.
func ParseKey(b []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return s, nil
}

// KeyPEM encodes a private key as PKCS#8 PEM.
func KeyPEM(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// CertPEM encodes a certificate as PEM.
func CertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
