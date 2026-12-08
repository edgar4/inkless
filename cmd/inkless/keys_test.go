package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/internal/devpki"
	"github.com/edgar4/inkless/internal/signer"
	"github.com/edgar4/inkless/internal/testenv"
	"github.com/edgar4/inkless/storage"
)

func cli(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(args, &out, &errOut); code != 0 {
		t.Fatalf("inkless %s: exit %d: %s%s", strings.Join(args, " "), code, out.String(), errOut.String())
	}
	return out.String()
}

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func verifyExit(t *testing.T, trust []string, data []byte) (code int, output string) {
	t.Helper()
	var out bytes.Buffer
	code = run(append(append([]string{"verify"}, trust...), write(t, t.TempDir(), "in", data)), &out, &out)
	return code, out.String()
}

func database(t *testing.T) string {
	t.Helper()
	url, drop, err := testenv.Database(context.Background(), "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(drop)
	t.Setenv("INKLESS_DATABASE_URL", url)
	return url
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestProductionKeys sets up production keys with the CLI for a key file and
// completes a request with them.
func TestProductionKeys(t *testing.T) {
	ctx := context.Background()
	url := database(t)
	dir := t.TempDir()
	key := ecKey(t)
	keyPEM, err := signer.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	keyURL := "file:" + write(t, dir, "seal.key", keyPEM)

	root := filepath.Join(dir, "root.key")
	list := filepath.Join(dir, "keys.json")
	tp := strings.TrimSpace(cli(t, "keys", "root", "-out", root))
	cli(t, "keys", "add", "-root", root, "-list", list, "-kid", "prod-1", "-key", keyURL)

	blk, _ := pem.Decode([]byte(cli(t, "keys", "csr", "-key", keyURL, "-cn", "Synthetic Seal")))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey := ecKey(t)
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: csr.Subject,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	pki, err := devpki.New(now)
	if err != nil {
		t.Fatal(err)
	}
	cli(t, "keys", "publish", "-list", list,
		"-chain", write(t, dir, "chain.pem", append(signer.CertPEM(leaf), signer.CertPEM(ca)...)),
		"-seal-ca", write(t, dir, "seal-ca.pem", signer.CertPEM(ca)),
		"-tsa-ca", write(t, dir, "tsa-ca.pem", signer.CertPEM(pki.TSARoot.Cert)))
	trust := filepath.Join(dir, "trust")
	cli(t, "keys", "trust", "-out", trust)
	if b, _ := os.ReadFile(filepath.Join(trust, "root.txt")); strings.TrimSpace(string(b)) != tp {
		t.Fatalf("trust root %q, want %q", b, tp)
	}

	st, err := openStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := signer.Production(ctx, st, key)
	if cerr := st.Close(); cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, perr := signer.Production(ctx, mustStore(t), ecKey(t)); perr == nil {
		t.Fatal("accepted a signing key that is not published")
	}
	if _, derr := signer.Dev(ctx, mustStore(t)); derr == nil || !strings.Contains(derr.Error(), "will not replace") {
		t.Fatalf("development keys over published keys: %v", derr)
	}
	env, err := testenv.StartWith(ctx, url, keys, pki.TSA)
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	final, pkg, err := env.Complete(ctx)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"-root", tp, "-seal-ca", filepath.Join(trust, "seal-ca.pem"), "-tsa-ca", filepath.Join(trust, "tsa-ca.pem")}
	for name, b := range map[string][]byte{"evidence.zip": pkg, "final.pdf": final} {
		if code, out := verifyExit(t, args, b); code != 0 {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
}

func mustStore(t *testing.T) storage.Store {
	t.Helper()
	st, err := openStore(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	return st
}

// TestRotationAndCompromise: packages made before a rotation keep
// verifying; marking a key compromised fails only evidence timestamped at
// or after the compromise.
func TestRotationAndCompromise(t *testing.T) {
	ctx := context.Background()
	url := database(t)
	dir := t.TempDir()
	pki, err := devpki.New(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keysA, err := signer.DevKeys(pki, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	complete := func(keys *signer.Keys) []byte {
		env, err := testenv.StartWith(ctx, url, keys, pki.TSA)
		if err != nil {
			t.Fatal(err)
		}
		defer env.Close()
		_, pkg, err := env.Complete(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return pkg
	}
	beforeP1 := time.Now().UTC().Add(-2 * time.Second)
	p1 := complete(keysA)

	rootPEM, _ := signer.KeyPEM(pki.KeyListRoot)
	root := write(t, dir, "root.key", rootPEM)
	list := write(t, dir, "keys.json", keysA.KeyList)
	keyB := ecKey(t)
	pubDER, _ := x509.MarshalPKIXPublicKey(keyB.Public())
	pub := write(t, dir, "b.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	cli(t, "keys", "add", "-root", root, "-list", list, "-kid", "key-b", "-public", pub, "-overlap", "0s")
	listB, _ := os.ReadFile(list)
	keysB := *keysA
	keysB.Evidence, keysB.EvidenceKID, keysB.KeyList = keyB, "key-b", listB
	p2 := complete(&keysB)

	trust := []string{"-root", keysA.RootThumbprint, "-keys", list, "-tsa-ca", write(t, dir, "tsa.pem", signer.CertPEM(pki.TSARoot.Cert))}
	for name, p := range map[string][]byte{"p1 after rotation": p1, "p2": p2} {
		if code, out := verifyExit(t, trust, p); code != 0 {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}

	cli(t, "keys", "compromise", "-root", root, "-list", list, "-kid", "dev-evidence-1")
	if code, out := verifyExit(t, trust, p1); code != 0 {
		t.Errorf("p1 with key compromised later: exit %d\n%s", code, out)
	}
	cli(t, "keys", "compromise", "-root", root, "-list", list, "-kid", "dev-evidence-1", "-at", beforeP1.Format(time.RFC3339Nano))
	if code, out := verifyExit(t, trust, p1); code != 1 || !strings.Contains(out, "compromised") {
		t.Errorf("p1 with key compromised earlier: exit %d\n%s", code, out)
	}
	if code, out := verifyExit(t, trust, p2); code != 0 {
		t.Errorf("p2 after compromise of the other key: exit %d\n%s", code, out)
	}
}
