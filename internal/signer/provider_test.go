package signer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenKeyFile(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := KeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "seal.key")
	if err = os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"file:" + path, "file://" + path} {
		s, oerr := OpenKey(context.Background(), raw)
		if oerr != nil || !SamePublic(s.Public(), k.Public()) {
			t.Fatalf("%s: %v", raw, oerr)
		}
	}
	if _, err = OpenKey(context.Background(), "file:"+path+".missing"); err == nil {
		t.Fatal("missing file opened")
	}
	if _, err = OpenKey(context.Background(), "gcpkms:x"); err == nil || !strings.Contains(err.Error(), "registered: file") {
		t.Fatalf("unknown scheme: %v", err)
	}
}
