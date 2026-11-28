package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/edgar4/inkless/evidence"
	"github.com/edgar4/inkless/internal/signer"
)

func runKeys(sub string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "")
	rootFile := fs.String("root", "", "")
	listFile := fs.String("list", "", "")
	kid := fs.String("kid", "", "")
	pubFile := fs.String("public", "", "")
	kmsKey := fs.String("kms", "", "")
	cn := fs.String("cn", "", "")
	at := fs.String("at", "", "")
	chain := fs.String("chain", "", "")
	sealCA := fs.String("seal-ca", "", "")
	tsaCA := fs.String("tsa-ca", "", "")
	overlap := fs.Duration("overlap", 24*time.Hour, "")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	ctx := context.Background()
	now := time.Now().UTC()
	switch sub {
	case "root":
		if *out == "" {
			return errors.New("-out is required")
		}
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		pemKey, err := signer.KeyPEM(k)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(pemKey); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		tp, err := evidence.Thumbprint(k.Public())
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, tp)
		return nil
	case "add", "compromise":
		if *rootFile == "" || *listFile == "" || *kid == "" {
			return errors.New("-root, -list and -kid are required")
		}
		rb, err := os.ReadFile(*rootFile)
		if err != nil {
			return err
		}
		root, err := signer.ParseKey(rb)
		if err != nil {
			return err
		}
		list, err := os.ReadFile(*listFile)
		if errors.Is(err, os.ErrNotExist) && sub == "add" {
			list, err = nil, nil
		}
		if err != nil {
			return err
		}
		if sub == "add" {
			pub, err := publicKey(ctx, *pubFile, *kmsKey)
			if err != nil {
				return err
			}
			list, err = signer.AddKey(root, list, *kid, pub, now, *overlap)
		} else {
			t := now
			if *at != "" {
				if t, err = time.Parse(time.RFC3339, *at); err != nil {
					return fmt.Errorf("-at: %w", err)
				}
			}
			list, err = signer.MarkCompromised(root, list, *kid, t, now)
		}
		if err != nil {
			return err
		}
		return os.WriteFile(*listFile, list, 0o644)
	case "csr":
		if *kmsKey == "" || *cn == "" {
			return errors.New("-kms and -cn are required")
		}
		k, err := openKMS(ctx, *kmsKey)
		if err != nil {
			return err
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: *cn}}, k)
		if err != nil {
			return err
		}
		return pem.Encode(stdout, &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	case "publish":
		var p signer.Published
		for _, f := range []struct {
			path string
			dst  *[]byte
		}{{*listFile, &p.KeyList}, {*chain, &p.SealChain}, {*sealCA, &p.SealRoots}, {*tsaCA, &p.TSARoots}} {
			if f.path == "" {
				continue
			}
			b, err := os.ReadFile(f.path)
			if err != nil {
				return err
			}
			*f.dst = b
		}
		st, err := openStore(ctx)
		if err != nil {
			return err
		}
		defer st.Close()
		return signer.Publish(ctx, st, p)
	case "trust":
		if *out == "" {
			return errors.New("-out is required")
		}
		st, err := openStore(ctx)
		if err != nil {
			return err
		}
		defer st.Close()
		p, err := signer.LoadPublished(ctx, st)
		if err != nil {
			return err
		}
		_, tp, err := evidence.ParseKeyList(p.KeyList)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
		for name, b := range map[string][]byte{"root.txt": []byte(tp + "\n"), "keys.json": p.KeyList, "seal-ca.pem": p.SealRoots, "tsa-ca.pem": p.TSARoots} {
			if b == nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(*out, name), b, 0o644); err != nil {
				return err
			}
		}
		return nil
	}
	return errUsage
}

func publicKey(ctx context.Context, pubFile, kmsKey string) (crypto.PublicKey, error) {
	switch {
	case (pubFile == "") == (kmsKey == ""):
		return nil, errors.New("give exactly one of -public and -kms")
	case kmsKey != "":
		k, err := openKMS(ctx, kmsKey)
		if err != nil {
			return nil, err
		}
		return k.Public(), nil
	}
	b, err := os.ReadFile(pubFile)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", pubFile)
	}
	return x509.ParsePKIXPublicKey(blk.Bytes)
}
