package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

type Manifest struct {
	Format    string            `json:"format"`
	RequestID string            `json:"request_id"`
	Files     map[string]string `json:"files"`
}

// NewManifest returns the canonical manifest for files (manifest excluded).
func NewManifest(requestID string, files map[string][]byte) ([]byte, error) {
	m := Manifest{Format: Format, RequestID: requestID, Files: map[string]string{}}
	for name, b := range files {
		if name != FileManifest {
			m.Files[name] = SHA256Hex(b)
		}
	}
	return Canonical(m)
}

type Limits struct {
	MaxFiles     int
	MaxFileSize  int64
	MaxTotalSize int64
}

var DefaultLimits = Limits{MaxFiles: 16, MaxFileSize: 64 << 20, MaxTotalSize: 192 << 20}

// ReadZip reads a package into memory, enforcing limits and rejecting unsafe,
// duplicate or directory entries.
func ReadZip(data []byte, l Limits) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) > l.MaxFiles {
		return nil, fmt.Errorf("too many entries (%d > %d)", len(zr.File), l.MaxFiles)
	}
	files := map[string][]byte{}
	var total int64
	for _, f := range zr.File {
		name := f.Name
		if name == "" || path.Clean(name) != name || path.IsAbs(name) || strings.HasPrefix(name, "../") || strings.Contains(name, `\`) || !f.Mode().IsRegular() {
			return nil, fmt.Errorf("unsafe entry %q", name)
		}
		if _, dup := files[name]; dup {
			return nil, fmt.Errorf("duplicate entry %q", name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, l.MaxFileSize+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if int64(len(b)) > l.MaxFileSize {
			return nil, fmt.Errorf("%s exceeds %d bytes", name, l.MaxFileSize)
		}
		if total += int64(len(b)); total > l.MaxTotalSize {
			return nil, fmt.Errorf("package exceeds %d bytes", l.MaxTotalSize)
		}
		files[name] = b
	}
	return files, nil
}

// WriteZip writes files in name order with the manifest first.
func WriteZip(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		if n != FileManifest {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if _, ok := files[FileManifest]; ok {
		names = append([]string{FileManifest}, names...)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[n]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

type Timestamper interface {
	// Timestamp returns an RFC 3161 TimeStampToken over SHA-256(data).
	Timestamp(ctx context.Context, data []byte) ([]byte, error)
}

type Input struct {
	Original    []byte
	Final       []byte
	SealChain   []*x509.Certificate
	KeyList     []byte
	Signer      crypto.Signer
	KeyID       string
	Timestamper Timestamper
}

// Build links ev's events, canonicalises it and assembles the package.
// The caller fills ev.Document from the original and final PDFs.
func Build(ctx context.Context, ev *Evidence, in Input) ([]byte, error) {
	ev.Format = Format
	if err := Link(ev.Events); err != nil {
		return nil, err
	}
	evJSON, err := Canonical(ev)
	if err != nil {
		return nil, err
	}
	return Assemble(ctx, ev.Request.ID, evJSON, in)
}

// Assemble signs evidenceJSON, timestamps the JWS and zips the package.
func Assemble(ctx context.Context, requestID string, evidenceJSON []byte, in Input) ([]byte, error) {
	if in.Signer == nil || in.Timestamper == nil || len(in.SealChain) == 0 || len(in.KeyList) == 0 {
		return nil, errors.New("evidence: signer, timestamper, seal chain and key list are required")
	}
	jws, err := SignJWS(in.Signer, in.KeyID, evidenceJSON)
	if err != nil {
		return nil, err
	}
	tsr, err := in.Timestamper.Timestamp(ctx, jws)
	if err != nil {
		return nil, err
	}
	var chain bytes.Buffer
	for _, c := range in.SealChain {
		if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return nil, err
		}
	}
	files := map[string][]byte{
		FileOriginal:  in.Original,
		FileFinal:     in.Final,
		FileEvidence:  evidenceJSON,
		FileJWS:       jws,
		FileTimestamp: tsr,
		FileKeyList:   in.KeyList,
		FileSealChain: chain.Bytes(),
	}
	if files[FileManifest], err = NewManifest(requestID, files); err != nil {
		return nil, err
	}
	return WriteZip(files)
}
