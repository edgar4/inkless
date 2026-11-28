package evidence

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path"
	"strings"
)

type Manifest struct {
	Format    string            `json:"format"`
	RequestID string            `json:"request_id"`
	Files     map[string]string `json:"files"`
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
