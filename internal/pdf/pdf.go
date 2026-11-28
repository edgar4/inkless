// Package pdf inspects uploaded PDFs: limits, encryption, existing
// signatures, and whether Inkless can seal them.
package pdf

import (
	"bytes"
	"errors"

	dpdf "github.com/digitorus/pdf"

	"github.com/edgar4/inkless/internal/seal"
)

var (
	ErrTooLarge     = errors.New("pdf exceeds the size limit")
	ErrMalformed    = errors.New("pdf is malformed")
	ErrEncrypted    = errors.New("pdf is encrypted")
	ErrTooManyPages = errors.New("pdf exceeds the page limit")
	ErrSigned       = errors.New("pdf already contains signatures")
	ErrUnsealable   = errors.New("pdf structure is not supported for sealing")
)

type Limits struct {
	MaxBytes int64
	MaxPages int
}

var DefaultLimits = Limits{MaxBytes: 20 << 20, MaxPages: 200}

// Inspect validates b and returns its page count.
func Inspect(b []byte, l Limits) (pages int, err error) {
	if int64(len(b)) > l.MaxBytes {
		return 0, ErrTooLarge
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		return 0, ErrMalformed
	}
	defer func() {
		if r := recover(); r != nil {
			pages, err = 0, ErrMalformed
		}
	}()
	r, err := dpdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		if bytes.Contains(b, []byte("/Encrypt")) {
			return 0, ErrEncrypted
		}
		return 0, ErrMalformed
	}
	if !r.Trailer().Key("Encrypt").IsNull() {
		return 0, ErrEncrypted
	}
	root := r.Trailer().Key("Root")
	if !root.Key("Perms").IsNull() || hasSignature(root.Key("AcroForm").Key("Fields")) {
		return 0, ErrSigned
	}
	pages = r.NumPage()
	if pages < 1 {
		return 0, ErrMalformed
	}
	if pages > l.MaxPages {
		return 0, ErrTooManyPages
	}
	if err := seal.Check(b); err != nil {
		return 0, ErrUnsealable
	}
	return pages, nil
}

func hasSignature(fields dpdf.Value) bool {
	for i := 0; i < fields.Len(); i++ {
		if f := fields.Index(i); f.Key("FT").Name() == "Sig" && !f.Key("V").IsNull() {
			return true
		}
	}
	return false
}
