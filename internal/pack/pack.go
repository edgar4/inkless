// Package pack produces evidence packages and signed key lists in the
// format defined by package evidence.
package pack

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"github.com/edgar4/inkless/evidence"
)

// Timestamper obtains RFC 3161 timestamps.
type Timestamper interface {
	// Timestamp returns an RFC 3161 TimeStampToken over SHA-256(data).
	Timestamp(ctx context.Context, data []byte) ([]byte, error)
}

// Input is what a package needs besides evidence.json.
type Input struct {
	// Original and Final are the PDFs stored as original.pdf and final.pdf.
	Original []byte
	Final    []byte
	// SealChain is the seal certificate followed by its intermediates.
	SealChain []*x509.Certificate
	// KeyList is the signed key list stored as keys/keys.json.
	KeyList []byte
	// Signer signs evidence.json with ES256; KeyID is the kid in the JWS
	// header and must appear in KeyList.
	Signer crypto.Signer
	KeyID  string
	// Timestamper timestamps the evidence signature.
	Timestamper Timestamper
}

// Build links ev's events, canonicalises it and assembles the package.
// The caller fills ev.Document from the original and final PDFs.
func Build(ctx context.Context, ev *evidence.Evidence, in Input) ([]byte, error) { //nolint:gocritic // hugeParam: exported signature is used by other packages
	ev.Format = evidence.Format
	if err := Link(ev.Events); err != nil {
		return nil, err
	}
	evJSON, err := evidence.Canonical(ev)
	if err != nil {
		return nil, fmt.Errorf("canonicalise evidence: %w", err)
	}
	return Assemble(ctx, ev.Request.ID, evJSON, in)
}

// Assemble signs evidenceJSON, timestamps the JWS and zips the package.
func Assemble(ctx context.Context, requestID string, evidenceJSON []byte, in Input) ([]byte, error) { //nolint:gocritic // hugeParam: exported signature is used by other packages
	if in.Signer == nil || in.Timestamper == nil || len(in.SealChain) == 0 || len(in.KeyList) == 0 {
		return nil, errors.New("pack: signer, timestamper, seal chain and key list are required")
	}
	jws, err := SignJWS(in.Signer, in.KeyID, evidenceJSON)
	if err != nil {
		return nil, err
	}
	tsr, err := in.Timestamper.Timestamp(ctx, jws)
	if err != nil {
		return nil, fmt.Errorf("timestamp evidence: %w", err)
	}
	var chain bytes.Buffer
	for _, c := range in.SealChain {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	files := map[string][]byte{
		evidence.FileOriginal:  in.Original,
		evidence.FileFinal:     in.Final,
		evidence.FileEvidence:  evidenceJSON,
		evidence.FileJWS:       jws,
		evidence.FileTimestamp: tsr,
		evidence.FileKeyList:   in.KeyList,
		evidence.FileSealChain: chain.Bytes(),
	}
	if files[evidence.FileManifest], err = NewManifest(requestID, files); err != nil {
		return nil, err
	}
	return WriteZip(files)
}

// NewManifest returns the canonical manifest for files (manifest excluded).
func NewManifest(requestID string, files map[string][]byte) ([]byte, error) {
	m := evidence.Manifest{Format: evidence.Format, RequestID: requestID, Files: map[string]string{}}
	for name, b := range files {
		if name != evidence.FileManifest {
			m.Files[name] = evidence.SHA256Hex(b)
		}
	}
	return evidence.Canonical(m)
}

// WriteZip writes files in name order with the manifest first.
func WriteZip(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		if n != evidence.FileManifest {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if _, ok := files[evidence.FileManifest]; ok {
		names = append([]string{evidence.FileManifest}, names...)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate})
		if err != nil {
			return nil, fmt.Errorf("zip %s: %w", n, err)
		}
		if _, err := w.Write(files[n]); err != nil {
			return nil, fmt.Errorf("zip %s: %w", n, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zip: %w", err)
	}
	return buf.Bytes(), nil
}

// Link sets Seq, PrevHash and Hash on events in order.
func Link(events []evidence.Event) error {
	prev := evidence.GenesisPrevHash
	for i := range events {
		events[i].Seq = int64(i + 1)
		events[i].PrevHash = prev
		events[i].Hash = ""
		raw, err := json.Marshal(events[i])
		if err != nil {
			return fmt.Errorf("event %d: %w", i+1, err)
		}
		if events[i].Hash, err = evidence.EventHash(raw); err != nil {
			return err
		}
		prev = events[i].Hash
	}
	return nil
}

// SignKeyList signs the canonical key list with the root key as a flattened
// JWS JSON document carrying the root public key in its protected header.
func SignKeyList(root crypto.Signer, kl evidence.KeyList) ([]byte, error) {
	kl.Format = evidence.KeyListFormat
	payload, err := evidence.Canonical(kl)
	if err != nil {
		return nil, err
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: cryptosigner.Opaque(root)}, &jose.SignerOptions{EmbedJWK: true})
	if err != nil {
		return nil, fmt.Errorf("key list signer: %w", err)
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return nil, fmt.Errorf("sign key list: %w", err)
	}
	return []byte(obj.FullSerialize()), nil
}

type kidSigner struct {
	jose.OpaqueSigner
	kid string
}

func (k kidSigner) Public() *jose.JSONWebKey {
	j := *k.OpaqueSigner.Public()
	j.KeyID = k.kid
	return &j
}

// SignJWS returns a detached compact ES256 JWS over payload with header kid.
func SignJWS(s crypto.Signer, kid string, payload []byte) ([]byte, error) {
	js, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: kidSigner{cryptosigner.Opaque(s), kid}}, nil)
	if err != nil {
		return nil, fmt.Errorf("evidence signer: %w", err)
	}
	obj, err := js.Sign(payload)
	if err != nil {
		return nil, fmt.Errorf("sign evidence: %w", err)
	}
	out, err := obj.DetachedCompactSerialize()
	if err != nil {
		return nil, fmt.Errorf("serialize JWS: %w", err)
	}
	return []byte(out), nil
}
