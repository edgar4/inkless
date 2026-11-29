// Package transit registers the signing key provider for an ecdsa-p256 key
// in the Transit secrets engine of OpenBao or HashiCorp Vault, for URLs of
// the form transit://HOST[:PORT]/MOUNT/KEY. The key never leaves the server.
//
// The token comes from VAULT_TOKEN, or is read before every request from the
// file named by the token_file query parameter (an agent sink that keeps it
// renewed). ca_file adds PEM roots for the server's certificate.
// transit+http:// uses plain HTTP and is allowed only to a loopback host.
package transit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/edgar4/inkless/internal/signer"
)

const timeout = 15 * time.Second

func init() {
	signer.RegisterKeyProvider("transit", Open)
	signer.RegisterKeyProvider("transit+http", Open)
}

// Signer signs digests with one version of a Transit key.
type Signer struct {
	http      *http.Client
	base      string
	name      string
	token     string
	tokenFile string
	version   int
	pub       crypto.PublicKey
}

var _ crypto.Signer = (*Signer)(nil)

// Open reads the public key of the latest version of the key named by u and
// returns a Signer pinned to that version.
func Open(ctx context.Context, u *url.URL) (crypto.Signer, error) {
	scheme := "https"
	if u.Scheme == "transit+http" {
		if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("transit: transit+http is allowed only to a loopback host")
		}
		scheme = "http"
	}
	i := strings.LastIndexByte(u.Path, '/')
	mount, name := strings.Trim(u.Path[:max(i, 0)], "/"), u.Path[i+1:]
	if u.Host == "" || mount == "" || name == "" {
		return nil, errors.New("transit: URL must be transit://HOST[:PORT]/MOUNT/KEY")
	}
	q := u.Query()
	s := &Signer{
		http:      &http.Client{Timeout: timeout},
		base:      scheme + "://" + u.Host + "/v1/" + mount + "/",
		name:      url.PathEscape(name),
		token:     os.Getenv("VAULT_TOKEN"),
		tokenFile: q.Get("token_file"),
	}
	if ca := q.Get("ca_file"); ca != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("transit: system roots: %w", err)
		}
		b, err := os.ReadFile(ca) //nolint:gosec // path is operator configuration
		if err != nil {
			return nil, fmt.Errorf("transit: ca_file: %w", err)
		}
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("transit: ca_file %s: no PEM certificates", ca)
		}
		s.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	var key struct {
		Type          string `json:"type"`
		LatestVersion int    `json:"latest_version"`
		Keys          map[string]struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	}
	if err := s.call(ctx, http.MethodGet, "keys/"+s.name, nil, &key); err != nil {
		return nil, err
	}
	if key.Type != "ecdsa-p256" {
		return nil, fmt.Errorf("transit: key %s is %q, want ecdsa-p256", name, key.Type)
	}
	blk, _ := pem.Decode([]byte(key.Keys[strconv.Itoa(key.LatestVersion)].PublicKey))
	if blk == nil {
		return nil, fmt.Errorf("transit: key %s has no public key for version %d", name, key.LatestVersion)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("transit: parse public key: %w", err)
	}
	s.version, s.pub = key.LatestVersion, pub
	return s, nil
}

// Public returns the public key of the pinned key version.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign signs a SHA-256 digest and returns an ASN.1 DER ECDSA signature. The
// random source is ignored.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != crypto.SHA256.Size() {
		return nil, fmt.Errorf("transit: only SHA-256 digests are supported, got %v", opts.HashFunc())
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var out struct {
		Signature string `json:"signature"`
	}
	in := map[string]any{
		"input": base64.StdEncoding.EncodeToString(digest), "prehashed": true, "hash_algorithm": "sha2-256",
		"marshaling_algorithm": "asn1", "key_version": s.version,
	}
	if err := s.call(ctx, http.MethodPost, "sign/"+s.name, in, &out); err != nil {
		return nil, err
	}
	if out.Signature == "" {
		return nil, errors.New("transit: empty signature")
	}
	sig, err := base64.StdEncoding.DecodeString(out.Signature[strings.LastIndexByte(out.Signature, ':')+1:])
	if err != nil {
		return nil, fmt.Errorf("transit: decode signature: %w", err)
	}
	return sig, nil
}

func (s *Signer) call(ctx context.Context, method, path string, in, out any) error {
	token := s.token
	if s.tokenFile != "" {
		b, err := os.ReadFile(s.tokenFile)
		if err != nil {
			return fmt.Errorf("transit: token_file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("transit: encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, body) //nolint:gosec // server URL is operator configuration
	if err != nil {
		return fmt.Errorf("transit: build request: %w", err)
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := s.http.Do(req) //nolint:gosec // server URL is operator configuration
	if err != nil {
		return fmt.Errorf("transit: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []string        `json:"errors"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&env); err != nil {
		return fmt.Errorf("transit: %s %s: status %d", method, path, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transit: status %d: %s", resp.StatusCode, strings.Join(env.Errors, "; "))
	}
	if err = json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("transit: decode response: %w", err)
	}
	return nil
}
