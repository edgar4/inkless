package transit

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeTransit(t *testing.T, k1, k2 *ecdsa.PrivateKey) *httptest.Server {
	pemOf := func(k *ecdsa.PrivateKey) string {
		der, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "s.test" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/pki/transit/keys/seal":
			_, _ = fmt.Fprintf(w, `{"data":{"type":"ecdsa-p256","latest_version":2,"keys":{"1":{"public_key":%q},"2":{"public_key":%q}}}}`, pemOf(k1), pemOf(k2))
		case "GET /v1/pki/transit/keys/rsa":
			_, _ = w.Write([]byte(`{"data":{"type":"rsa-2048","latest_version":1,"keys":{}}}`))
		case "POST /v1/pki/transit/sign/seal":
			var in struct {
				Input      string `json:"input"`
				Prehashed  bool   `json:"prehashed"`
				Hash       string `json:"hash_algorithm"`
				Marshaling string `json:"marshaling_algorithm"`
				KeyVersion int    `json:"key_version"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !in.Prehashed || in.Hash != "sha2-256" || in.Marshaling != "asn1" || in.KeyVersion != 2 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":["bad request"]}`))
				return
			}
			digest, _ := base64.StdEncoding.DecodeString(in.Input)
			sig, err := ecdsa.SignASN1(rand.Reader, k2, digest)
			if err != nil {
				t.Error(err)
			}
			_, _ = fmt.Fprintf(w, `{"data":{"signature":"vault:v2:%s"}}`, base64.StdEncoding.EncodeToString(sig))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
		}
	}))
}

func open(t *testing.T, raw string) (crypto.Signer, error) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Open(context.Background(), u)
}

func TestSign(t *testing.T) {
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := fakeTransit(t, k1, k2)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("s.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for raw, envToken := range map[string]string{
		"transit+http://" + host + "/pki/transit/seal":                         "s.test",
		"transit+http://" + host + "/pki/transit/seal?token_file=" + tokenFile: "",
	} {
		t.Setenv("VAULT_TOKEN", envToken)
		s, err := open(t, raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if !k2.PublicKey.Equal(s.Public()) {
			t.Fatal("not pinned to the latest version")
		}
		digest := sha256.Sum256([]byte("synthetic"))
		sig, err := s.Sign(nil, digest[:], crypto.SHA256)
		if err != nil || !ecdsa.VerifyASN1(&k2.PublicKey, digest[:], sig) {
			t.Fatalf("sign: %v", err)
		}
		if _, err = s.Sign(nil, digest[:], crypto.SHA384); err == nil {
			t.Fatal("SHA-384 accepted")
		}
	}
}

func TestOpenErrors(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv := fakeTransit(t, k, k)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	t.Setenv("VAULT_TOKEN", "s.test")
	for raw, want := range map[string]string{
		"transit+http://sign.example.test/transit/seal": "loopback",
		"transit+http://" + host + "/seal":              "MOUNT/KEY",
		"transit+http://" + host + "/pki/transit/rsa":   "want ecdsa-p256",
		"transit+http://" + host + "/pki/transit/nope":  "status 404",
		"transit://" + host + "/t/k?ca_file=/missing":   "ca_file",
	} {
		if _, err := open(t, raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
	t.Setenv("VAULT_TOKEN", "wrong")
	if _, err := open(t, "transit+http://"+host+"/pki/transit/seal"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("bad token: %v", err)
	}
}

func TestOpenBao(t *testing.T) {
	raw := os.Getenv("INKLESS_TEST_TRANSIT_URL")
	if raw == "" {
		t.Skip("INKLESS_TEST_TRANSIT_URL not set")
	}
	s, err := open(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic"))
	sig, err := s.Sign(nil, digest[:], crypto.SHA256)
	if err != nil || !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatalf("sign: %v", err)
	}
}
