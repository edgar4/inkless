package awskms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
	if in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha256 {
		f.t.Errorf("algorithm = %q", in.SigningAlgorithm)
	}
	sig, err := f.key.Sign(rand.Reader, in.Message, crypto.SHA256)
	return &kms.SignOutput{Signature: sig}, err
}

func TestECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeClient{t: t, key: key}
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

func TestRejectsOtherKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.Signer{rsaKey, p384} {
		if _, err := New(context.Background(), &fakeClient{t: t, key: key}, testKeyID); err == nil {
			t.Fatalf("%T accepted", key.Public())
		}
	}
}

func TestGetPublicKeyError(t *testing.T) {
	want := errors.New("boom")
	_, err := New(context.Background(), &fakeClient{t: t, pubErr: want}, testKeyID)
	if !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}
}
