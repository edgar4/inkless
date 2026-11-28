package awskms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const testKeyID = "alias/test"

type fakeClient struct {
	t      *testing.T
	key    crypto.Signer
	pubErr error
	wantAl types.SigningAlgorithmSpec
	hash   crypto.Hash
	pss    bool
}

func (f *fakeClient) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	if f.pubErr != nil {
		return nil, f.pubErr
	}
	if *in.KeyId != testKeyID {
		f.t.Errorf("key id = %q", *in.KeyId)
	}
	der, err := x509.MarshalPKIXPublicKey(f.key.Public())
	if err != nil {
		f.t.Fatal(err)
	}
	return &kms.GetPublicKeyOutput{PublicKey: der}, nil
}

func (f *fakeClient) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	if *in.KeyId != testKeyID {
		f.t.Errorf("key id = %q", *in.KeyId)
	}
	if in.MessageType != types.MessageTypeDigest {
		f.t.Errorf("message type = %q", in.MessageType)
	}
	if in.SigningAlgorithm != f.wantAl {
		f.t.Errorf("algorithm = %q, want %q", in.SigningAlgorithm, f.wantAl)
	}
	var opts crypto.SignerOpts = f.hash
	if f.pss {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: f.hash}
	}
	sig, err := f.key.Sign(rand.Reader, in.Message, opts)
	return &kms.SignOutput{Signature: sig}, err
}

func TestECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeClient{t: t, key: key, wantAl: types.SigningAlgorithmSpecEcdsaSha256, hash: crypto.SHA256}
	s, err := New(context.Background(), f, testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("hello"))
	sig, err := s.Sign(nil, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("signature does not verify")
	}
	if _, err := s.Sign(nil, make([]byte, 48), crypto.SHA384); err == nil {
		t.Fatal("want error for P-256 with SHA-384")
	}
	if _, err := s.Sign(nil, digest[:], crypto.SHA256.HashFunc()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, digest[:10], crypto.SHA256); err == nil {
		t.Fatal("want error for wrong digest length")
	}
}

func TestRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		hash crypto.Hash
		pss  bool
		al   types.SigningAlgorithmSpec
	}{
		{"pkcs256", crypto.SHA256, false, types.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
		{"pkcs512", crypto.SHA512, false, types.SigningAlgorithmSpecRsassaPkcs1V15Sha512},
		{"pss256", crypto.SHA256, true, types.SigningAlgorithmSpecRsassaPssSha256},
		{"pss512", crypto.SHA512, true, types.SigningAlgorithmSpecRsassaPssSha512},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeClient{t: t, key: key, wantAl: c.al, hash: c.hash, pss: c.pss}
			s, newErr := New(context.Background(), f, testKeyID)
			if newErr != nil {
				t.Fatal(newErr)
			}
			var digest []byte
			if c.hash == crypto.SHA256 {
				d := sha256.Sum256([]byte("hello"))
				digest = d[:]
			} else {
				d := sha512.Sum512([]byte("hello"))
				digest = d[:]
			}
			var opts crypto.SignerOpts = c.hash
			if c.pss {
				opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: c.hash}
			}
			sig, signErr := s.Sign(nil, digest, opts)
			if signErr != nil {
				t.Fatal(signErr)
			}
			pub := s.Public().(*rsa.PublicKey)
			if c.pss {
				signErr = rsa.VerifyPSS(pub, c.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
			} else {
				signErr = rsa.VerifyPKCS1v15(pub, c.hash, digest, sig)
			}
			if signErr != nil {
				t.Fatal(signErr)
			}
		})
	}

	s, err := New(context.Background(), &fakeClient{t: t, key: key}, testKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(nil, make([]byte, 20), crypto.SHA1); err == nil {
		t.Fatal("want error for SHA-1")
	}
}

func TestGetPublicKeyError(t *testing.T) {
	want := errors.New("boom")
	_, err := New(context.Background(), &fakeClient{t: t, pubErr: want}, testKeyID)
	if !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
}
