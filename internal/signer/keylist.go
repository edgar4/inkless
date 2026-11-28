package signer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/pack"
)

func openList(root crypto.Signer, list []byte) (*evidence.KeyList, error) {
	if list == nil {
		return &evidence.KeyList{}, nil
	}
	kl, tp, err := evidence.ParseKeyList(list)
	if err != nil {
		return nil, err
	}
	want, err := evidence.Thumbprint(root.Public())
	if err != nil {
		return nil, err
	}
	if tp != want {
		return nil, errors.New("the key list was signed by a different root key")
	}
	return kl, nil
}

// AddKey returns list (nil starts a new one) re-signed by root with pub
// added as the active key kid. Keys active until now are retired with
// not_after = now + overlap, which leaves time to deploy the new key. They
// stay listed, so earlier evidence keeps verifying.
func AddKey(root crypto.Signer, list []byte, kid string, pub crypto.PublicKey, now time.Time, overlap time.Duration) ([]byte, error) {
	if k, ok := pub.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("evidence keys must be ECDSA P-256 (ES256)")
	}
	kl, err := openList(root, list)
	if err != nil {
		return nil, err
	}
	if kid == "" || kl.Find(kid) != nil {
		return nil, fmt.Errorf("kid %q is empty or already listed", kid)
	}
	for i := range kl.Keys {
		if k := &kl.Keys[i]; k.Status == evidence.KeyActive {
			end := now.Add(overlap)
			k.Status, k.NotAfter = evidence.KeyRetired, &end
		}
	}
	kl.Keys = append(kl.Keys, evidence.Key{KID: kid, Alg: string(jose.ES256), PublicKey: jose.JSONWebKey{Key: pub}, NotBefore: now.Truncate(time.Second), Status: evidence.KeyActive})
	kl.IssuedAt = now
	return pack.SignKeyList(root, *kl)
}

// MarkCompromised returns list re-signed by root with kid marked
// compromised from at. Evidence timestamped before at remains assessable;
// later evidence signed with kid fails verification.
func MarkCompromised(root crypto.Signer, list []byte, kid string, at, now time.Time) ([]byte, error) {
	kl, err := openList(root, list)
	if err != nil {
		return nil, err
	}
	k := kl.Find(kid)
	if k == nil {
		return nil, fmt.Errorf("kid %q is not listed", kid)
	}
	k.Status, k.CompromisedAt = evidence.KeyCompromised, &at
	kl.IssuedAt = now
	return pack.SignKeyList(root, *kl)
}
