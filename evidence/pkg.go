package evidence

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"
)

// Manifest is manifest.json. It is not signed: it detects accidental damage
// and lists the contents.
type Manifest struct {
	Format    string `json:"format"`
	RequestID string `json:"request_id"`
	// Files maps each entry name except the manifest to the lowercase hex
	// SHA-256 of its bytes.
	Files map[string]string `json:"files"`
}

// Limits bound the resources ReadZip spends on a package.
type Limits struct {
	// MaxFiles is the maximum number of entries.
	MaxFiles int
	// MaxFileSize is the maximum decompressed size of one entry in bytes.
	MaxFileSize int64
	// MaxTotalSize is the maximum decompressed size of all entries in bytes.
	MaxTotalSize int64
}

// DefaultLimits are the limits used by the verifier when none are set: 16
// entries, 64 MiB per entry and 192 MiB in total.
var DefaultLimits = Limits{MaxFiles: 16, MaxFileSize: 64 << 20, MaxTotalSize: 192 << 20}

// ReadZip reads a package into memory, enforcing limits and rejecting unsafe,
// duplicate or directory entries.
func ReadZip(data []byte, l Limits) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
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
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, l.MaxFileSize+1))
		_ = rc.Close()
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
