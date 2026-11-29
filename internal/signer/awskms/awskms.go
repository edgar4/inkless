// Package awskms registers the signing key provider for URLs of the form
// awskms:KEY (a key id, alias/NAME or key ARN), backed by AWS KMS.
package awskms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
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
// be ECDSA or RSA.
func New(ctx context.Context, c Client, keyID string) (*Signer, error) {
	out, err := c.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyID})
	if err != nil {
		return nil, fmt.Errorf("awskms: get public key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("awskms: parse public key: %w", err)
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
	default:
		return nil, fmt.Errorf("awskms: unsupported key type %T", pub)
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

// Sign signs digest in KMS with a 15 second timeout. The random source is
// ignored. For RSA keys, opts selects PSS when it is a *rsa.PSSOptions and
// PKCS #1 v1.5 otherwise.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	alg, err := s.algorithm(opts)
	if err != nil {
		return nil, err
	}
	if len(digest) != opts.HashFunc().Size() {
		return nil, fmt.Errorf("awskms: digest length %d does not match %v", len(digest), opts.HashFunc())
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	out, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            &s.keyID,
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: alg,
	})
	if err != nil {
		return nil, fmt.Errorf("awskms: sign: %w", err)
	}
	return out.Signature, nil
}

func (s *Signer) algorithm(opts crypto.SignerOpts) (types.SigningAlgorithmSpec, error) {
	h := opts.HashFunc()
	switch pub := s.pub.(type) {
	case *ecdsa.PublicKey:
		switch {
		case pub.Curve == elliptic.P256() && h == crypto.SHA256:
			return types.SigningAlgorithmSpecEcdsaSha256, nil
		case pub.Curve == elliptic.P384() && h == crypto.SHA384:
			return types.SigningAlgorithmSpecEcdsaSha384, nil
		}
		return "", fmt.Errorf("awskms: unsupported ECDSA curve %s with hash %v", pub.Curve.Params().Name, h)
	case *rsa.PublicKey:
		_, pss := opts.(*rsa.PSSOptions)
		switch {
		case h == crypto.SHA256 && pss:
			return types.SigningAlgorithmSpecRsassaPssSha256, nil
		case h == crypto.SHA384 && pss:
			return types.SigningAlgorithmSpecRsassaPssSha384, nil
		case h == crypto.SHA512 && pss:
			return types.SigningAlgorithmSpecRsassaPssSha512, nil
		case h == crypto.SHA256:
			return types.SigningAlgorithmSpecRsassaPkcs1V15Sha256, nil
		case h == crypto.SHA384:
			return types.SigningAlgorithmSpecRsassaPkcs1V15Sha384, nil
		case h == crypto.SHA512:
			return types.SigningAlgorithmSpecRsassaPkcs1V15Sha512, nil
		}
		return "", fmt.Errorf("awskms: unsupported RSA hash %v", h)
	}
	return "", fmt.Errorf("awskms: unsupported key type %T", s.pub)
}
