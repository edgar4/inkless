package evidence

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// KeyListFormat is the value of KeyList.Format.
const KeyListFormat = "inkless-keys/1"

// Values of Key.Status.
const (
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

// Key is one evidence signing key and its validity.
type Key struct {
	// KID is the key id carried in the evidence.jws header.
	KID string `json:"kid"`
	// Alg is the JWS algorithm; verifiers accept only "ES256".
	Alg       string          `json:"alg"`
	PublicKey jose.JSONWebKey `json:"jwk"`
	// NotBefore and NotAfter bound when the key may sign; a nil NotAfter has
	// no end.
	NotBefore time.Time  `json:"not_before"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	// Status is one of KeyActive, KeyRetired or KeyCompromised.
	Status string `json:"status"`
	// CompromisedAt is when the key stopped being trustworthy; signatures
	// from then on are rejected by ValidAt.
	CompromisedAt *time.Time `json:"compromised_at,omitempty"`
}

// Find returns the key with the given id, or nil if there is none.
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
		return "", fmt.Errorf("jwk thumbprint: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}

// ParseKeyList verifies a signed key list against the key in its own header
// and returns the list with that key's thumbprint. The caller decides whether
// the thumbprint is trusted.
func ParseKeyList(data []byte) (*KeyList, string, error) {
	obj, err := jose.ParseSignedJSON(string(data), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, "", fmt.Errorf("parse key list: %w", err)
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
		return nil, "", fmt.Errorf("verify key list: %w", err)
	}
	tp, err := Thumbprint(jwk.Key)
	if err != nil {
		return nil, "", err
	}
	var kl KeyList
	if err := json.Unmarshal(payload, &kl); err != nil {
		return nil, "", fmt.Errorf("decode key list: %w", err)
	}
	if kl.Format != KeyListFormat {
		return nil, "", fmt.Errorf("unknown key list format %q", kl.Format)
	}
	return &kl, tp, nil
}
