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
	ctx := context.Background()
	switch sub {
	case "root":
		return keysRoot(args, stdout, stderr)
	case "add":
		return keysAdd(ctx, args, stderr)
	case "compromise":
		return keysCompromise(args, stderr)
	case "csr":
		return keysCSR(ctx, args, stdout, stderr)
	case "publish":
		return keysPublish(ctx, args, stderr)
	case "trust":
		return keysTrust(ctx, args, stderr)
	}
	return errUsage
}

func parseFlags(fs *flag.FlagSet, args []string, positional int) error {
	if err := fs.Parse(args); err != nil || fs.NArg() != positional {
		return errUsage
	}
	return nil
}

func keysRoot(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("keys root", stderr)
	out := fs.String("out", "", "")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	if *out == "" {
		return usageError("-out is required")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate root key: %w", err)
	}
	pemKey, err := signer.KeyPEM(k)
	if err != nil {
		return err
	}
	tp, err := evidence.Thumbprint(k.Public())
	if err != nil {
		return fmt.Errorf("thumbprint: %w", err)
	}
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is an operator-supplied CLI argument
	if err != nil {
		return fmt.Errorf("create root key file: %w", err)
	}
	if _, err = file.Write(pemKey); err != nil {
		_ = file.Close()
		return fmt.Errorf("write root key file: %w", err)
	}
	if err = file.Close(); err != nil {
		return fmt.Errorf("close root key file: %w", err)
	}
	if _, err = fmt.Fprintln(stdout, tp); err != nil {
		return fmt.Errorf("write thumbprint: %w", err)
	}
	return nil
}

func keysAdd(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlagSet("keys add", stderr)
	rootFile := fs.String("root", "", "")
	listFile := fs.String("list", "", "")
	kid := fs.String("kid", "", "")
	pubFile := fs.String("public", "", "")
	keyURL := fs.String("key", "", "")
	overlap := fs.Duration("overlap", 24*time.Hour, "")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	root, list, err := loadRootAndList(*rootFile, *listFile, *kid, true)
	if err != nil {
		return err
	}
	pub, err := publicKey(ctx, *pubFile, *keyURL)
	if err != nil {
		return err
	}
	list, err = signer.AddKey(root, list, *kid, pub, time.Now().UTC(), *overlap)
	if err != nil {
		return fmt.Errorf("update key list: %w", err)
	}
	return writePublic(*listFile, list)
}

func keysCompromise(args []string, stderr io.Writer) error {
	fs := newFlagSet("keys compromise", stderr)
	rootFile := fs.String("root", "", "")
	listFile := fs.String("list", "", "")
	kid := fs.String("kid", "", "")
	atFlag := fs.String("at", "", "")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	root, list, err := loadRootAndList(*rootFile, *listFile, *kid, false)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	at := now
	if *atFlag != "" {
		if at, err = time.Parse(time.RFC3339, *atFlag); err != nil {
			return usageError(fmt.Sprintf("-at: %v", err))
		}
	}
	list, err = signer.MarkCompromised(root, list, *kid, at, now)
	if err != nil {
		return fmt.Errorf("update key list: %w", err)
	}
	return writePublic(*listFile, list)
}

func loadRootAndList(rootFile, listFile, kid string, listOptional bool) (root crypto.Signer, list []byte, err error) {
	if rootFile == "" || listFile == "" || kid == "" {
		return nil, nil, usageError("-root, -list and -kid are required")
	}
	rb, err := readFile(rootFile)
	if err != nil {
		return nil, nil, err
	}
	if root, err = signer.ParseKey(rb); err != nil {
		return nil, nil, err
	}
	list, err = readFile(listFile)
	if errors.Is(err, os.ErrNotExist) && listOptional {
		return root, nil, nil
	}
	return root, list, err
}

func keysCSR(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("keys csr", stderr)
	keyURL := fs.String("key", "", "")
	cn := fs.String("cn", "", "")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	if *keyURL == "" || *cn == "" {
		return usageError("-key and -cn are required")
	}
	k, err := signer.OpenKey(ctx, *keyURL)
	if err != nil {
		return fmt.Errorf("open signing key: %w", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: *cn}}, k)
	if err != nil {
		return fmt.Errorf("create csr: %w", err)
	}
	if err = pem.Encode(stdout, &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}); err != nil {
		return fmt.Errorf("write csr: %w", err)
	}
	return nil
}

func keysPublish(ctx context.Context, args []string, stderr io.Writer) (err error) {
	fs := newFlagSet("keys publish", stderr)
	listFile := fs.String("list", "", "")
	chain := fs.String("chain", "", "")
	sealCA := fs.String("seal-ca", "", "")
	tsaCA := fs.String("tsa-ca", "", "")
	if perr := parseFlags(fs, args, 0); perr != nil {
		return perr
	}
	var p signer.Published
	for _, in := range []struct {
		path string
		dst  *[]byte
	}{{*listFile, &p.KeyList}, {*chain, &p.SealChain}, {*sealCA, &p.SealRoots}, {*tsaCA, &p.TSARoots}} {
		if in.path == "" {
			continue
		}
		if *in.dst, err = readFile(in.path); err != nil {
			return err
		}
	}
	st, err := openStore(ctx, false)
	if err != nil {
		return err
	}
	defer func() { err = closeStore(st, err) }()
	return signer.Publish(ctx, st, &p)
}

func keysTrust(ctx context.Context, args []string, stderr io.Writer) (err error) {
	fs := newFlagSet("keys trust", stderr)
	out := fs.String("out", "", "")
	if perr := parseFlags(fs, args, 0); perr != nil {
		return perr
	}
	if *out == "" {
		return usageError("-out is required")
	}
	st, err := openStore(ctx, true)
	if err != nil {
		return err
	}
	defer func() { err = closeStore(st, err) }()
	p, err := signer.LoadPublished(ctx, st)
	if err != nil {
		return fmt.Errorf("load published keys: %w", err)
	}
	_, tp, err := evidence.ParseKeyList(p.KeyList)
	if err != nil {
		return fmt.Errorf("parse published key list: %w", err)
	}
	if err = os.MkdirAll(*out, 0o755); err != nil { //nolint:gosec // trust anchors are public and meant to be distributed
		return fmt.Errorf("create trust directory: %w", err)
	}
	for name, b := range map[string][]byte{"root.txt": []byte(tp + "\n"), "keys.json": p.KeyList, "seal-ca.pem": p.SealRoots, "tsa-ca.pem": p.TSARoots} {
		if b == nil {
			continue
		}
		if werr := writePublic(filepath.Join(*out, name), b); werr != nil {
			return werr
		}
	}
	return nil
}

func writePublic(path string, b []byte) error {
	if err := os.WriteFile(path, b, 0o644); err != nil { //nolint:gosec // public key material meant to be distributed; path is an operator-supplied CLI argument
		return fmt.Errorf("write file: %w", err)
	}
	return nil
}

func publicKey(ctx context.Context, pubFile, keyURL string) (crypto.PublicKey, error) {
	switch {
	case (pubFile == "") == (keyURL == ""):
		return nil, usageError("give exactly one of -public and -key")
	case keyURL != "":
		k, err := signer.OpenKey(ctx, keyURL)
		if err != nil {
			return nil, fmt.Errorf("open signing key: %w", err)
		}
		return k.Public(), nil
	}
	b, err := readFile(pubFile)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", pubFile)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pubFile, err)
	}
	return pub, nil
}
