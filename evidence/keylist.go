package evidence

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
)

const (
	KeyListFormat = "inkless-keys/1"

	KeyActive      = "active"
	KeyRetired     = "retired"
	KeyCompromised = "compromised"
)

// KeyList is the payload of the signed key list served at
// /.well-known/inkless/keys.json and copied into each package.
type KeyList struct {
	Format   string    `json:"format"`
	IssuedAt time.Time `json:"issued_at"`
	Keys     []Key     `json:"keys"`
}

type Key struct {
	KID           string          `json:"kid"`
	Alg           string          `json:"alg"`
	PublicKey     jose.JSONWebKey `json:"jwk"`
	NotBefore     time.Time       `json:"not_before"`
	NotAfter      *time.Time      `json:"not_after,omitempty"`
	Status        string          `json:"status"`
	CompromisedAt *time.Time      `json:"compromised_at,omitempty"`
}

func (kl *KeyList) Find(kid string) *Key {
	for i := range kl.Keys {
		if kl.Keys[i].KID == kid {
			return &kl.Keys[i]
		}
	}
	return nil
}

// ValidAt reports whether the key could produce a trustworthy signature at t.
func (k *Key) ValidAt(t time.Time) error {
	if t.Before(k.NotBefore) {
		return fmt.Errorf("key %s not valid before %s", k.KID, k.NotBefore.Format(time.RFC3339))
	}
	if k.NotAfter != nil && t.After(*k.NotAfter) {
		return fmt.Errorf("key %s expired at %s", k.KID, k.NotAfter.Format(time.RFC3339))
	}
	if k.CompromisedAt != nil && !t.Before(*k.CompromisedAt) {
		return fmt.Errorf("key %s compromised at %s", k.KID, k.CompromisedAt.Format(time.RFC3339))
	}
	return nil
}

// Thumbprint returns the RFC 7638 SHA-256 JWK thumbprint of pub, base64url.
// Verifiers pin the key-list root by this value.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	t, err := (&jose.JSONWebKey{Key: pub}).Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

// SignKeyList signs the canonical key list with the root key as a flattened
// JWS JSON document carrying the root public key in its protected header.
func SignKeyList(root crypto.Signer, kl KeyList) ([]byte, error) {
	kl.Format = KeyListFormat
	payload, err := Canonical(kl)
	if err != nil {
		return nil, err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(root)}, &jose.SignerOptions{EmbedJWK: true})
	if err != nil {
		return nil, err
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return nil, err
	}
	return []byte(obj.FullSerialize()), nil
}

// ParseKeyList verifies a signed key list against the key in its own header
// and returns the list with that key's thumbprint. The caller decides whether
// the thumbprint is trusted.
func ParseKeyList(data []byte) (*KeyList, string, error) {
	obj, err := jose.ParseSignedJSON(string(data), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, "", err
	}
	if len(obj.Signatures) != 1 {
		return nil, "", errors.New("key list must have exactly one signature")
	}
	jwk := obj.Signatures[0].Protected.JSONWebKey
	if jwk == nil || !jwk.IsPublic() {
		return nil, "", errors.New("key list header has no public root key")
	}
	payload, err := obj.Verify(jwk)
	if err != nil {
		return nil, "", err
	}
	tp, err := Thumbprint(jwk.Key)
	if err != nil {
		return nil, "", err
	}
	var kl KeyList
	if err := json.Unmarshal(payload, &kl); err != nil {
		return nil, "", err
	}
	if kl.Format != KeyListFormat {
		return nil, "", fmt.Errorf("unknown key list format %q", kl.Format)
	}
	return &kl, tp, nil
}

type kidSigner struct {
	jose.OpaqueSigner
	kid string
}

func (k kidSigner) Public() *jose.JSONWebKey {
	j := *k.OpaqueSigner.Public()
	j.KeyID = k.kid
	return &j
}

// SignJWS returns a detached compact ES256 JWS over payload with header kid.
func SignJWS(s crypto.Signer, kid string, payload []byte) ([]byte, error) {
	js, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: kidSigner{cryptosigner.Opaque(s), kid}}, nil)
	if err != nil {
		return nil, err
	}
	obj, err := js.Sign(payload)
	if err != nil {
		return nil, err
	}
	out, err := obj.DetachedCompactSerialize()
	return []byte(out), err
}
