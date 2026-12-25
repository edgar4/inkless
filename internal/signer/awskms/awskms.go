// Package awskms registers the signing key provider for URLs of the form
// awskms:KEY (a key id, alias/NAME or key ARN), backed by AWS KMS.
package awskms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/edgar4/inkless/internal/signer"
)

func init() {
	signer.RegisterKeyProvider("awskms", func(ctx context.Context, u *url.URL) (crypto.Signer, error) { return Open(ctx, u.Opaque) })
}

const signTimeout = 15 * time.Second

// Client is the subset of the KMS API Signer uses.
type Client interface {
	Sign(ctx context.Context, params *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
}

// Signer signs digests with a KMS asymmetric key.
type Signer struct {
	client Client
	keyID  string
	pub    crypto.PublicKey
}

var _ crypto.Signer = (*Signer)(nil)

// New returns a Signer for keyID, reading its public key from c. The key must
// be ECDSA P-256 (ECC_NIST_P256), which the evidence format requires.
func New(ctx context.Context, c Client, keyID string) (*Signer, error) {
	out, err := c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyID})
	if err != nil {
		return nil, fmt.Errorf("awskms: get public key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("awskms: parse public key: %w", err)
	}
	if k, ok := pub.(*ecdsa.PublicKey); !ok || k.Curve != elliptic.P256() {
		return nil, errors.New("awskms: the key must be ECC_NIST_P256")
	}
	return &Signer{client: c, keyID: keyID, pub: pub}, nil
}

// Open is New with a client built from the default AWS configuration.
func Open(ctx context.Context, keyID string) (*Signer, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("awskms: load config: %w", err)
	}
	return New(ctx, kms.NewFromConfig(cfg), keyID)
}

// Public returns the KMS key's public key.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign signs a SHA-256 digest in KMS with a 15 second timeout. The random
// source is ignored.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("awskms: only SHA-256 digests are supported")
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	out, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            &s.keyID,
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
	})
	if err != nil {
		return nil, fmt.Errorf("awskms: sign: %w", err)
	}
	return out.Signature, nil
}
