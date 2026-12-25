// Package pdf inspects uploaded PDFs: limits, encryption, existing
// signatures, and whether Inkless can seal them.
package pdf

import (
	"bytes"
	"context"
	"errors"

	dpdf "github.com/digitorus/pdf"

	"github.com/edgar4/inkless/internal/seal"
)

// Errors returned by Inspect, one per rejection reason.
var (
	// ErrTooLarge means the file exceeds Limits.MaxBytes.
	ErrTooLarge = errors.New("pdf exceeds the size limit")
	// ErrMalformed means the input is not a parseable PDF.
	ErrMalformed = errors.New("pdf is malformed")
	// ErrEncrypted means the PDF has an Encrypt dictionary.
	ErrEncrypted = errors.New("pdf is encrypted")
	// ErrTooManyPages means the PDF has more than Limits.MaxPages pages.
	ErrTooManyPages = errors.New("pdf exceeds the page limit")
	// ErrSigned means the PDF already carries a signature or certification.
	ErrSigned = errors.New("pdf already contains signatures")
	// ErrUnsealable means the PDF structure cannot be sealed by this service.
	ErrUnsealable = errors.New("pdf structure is not supported for sealing")
)

// Limits bounds the PDFs Inspect accepts.
type Limits struct {
	// MaxBytes is the largest accepted file size in bytes.
	MaxBytes int64
	// MaxPages is the largest accepted page count.
	MaxPages int
}

const (
	maxFieldDepth = 16
	maxFieldNodes = 10000
)

// DefaultLimits allows 20 MiB and 200 pages.
var DefaultLimits = Limits{MaxBytes: 20 << 20, MaxPages: 200}

// Inspect validates b against l and returns its page count. It returns one of
// the Err values when b is rejected and never panics on malformed input.
func Inspect(b []byte, l Limits) (int, error) {
	pages, err := structure(b, l)
	if err == nil && seal.Check(context.Background(), b) != nil {
		return 0, ErrUnsealable
	}
	return pages, err
}

// structure is Inspect without the trial seal.
func structure(b []byte, l Limits) (pages int, err error) {
	if int64(len(b)) > l.MaxBytes {
		return 0, ErrTooLarge
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		return 0, ErrMalformed
	}
	if err = scan(b); err != nil {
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
	fields := root.Key("AcroForm").Key("Fields")
	budget := maxFieldNodes
	signed, err := hasSignature(&fields, "", false, 0, &budget)
	if err != nil {
		return 0, err
	}
	if signed || !root.Key("Perms").IsNull() {
		return 0, ErrSigned
	}
	pages = r.NumPage()
	if pages < 1 {
		return 0, ErrMalformed
	}
	if pages > l.MaxPages {
		return 0, ErrTooManyPages
	}
	return pages, nil
}

func hasSignature(fields *dpdf.Value, ft string, hasV bool, depth int, budget *int) (bool, error) {
	if depth > maxFieldDepth {
		return false, ErrMalformed
	}
	for i := 0; i < fields.Len(); i++ {
		*budget--
		if *budget < 0 {
			return false, ErrMalformed
		}
		f := fields.Index(i)
		t, v := ft, hasV || !f.Key("V").IsNull()
		if n := f.Key("FT").Name(); n != "" {
			t = n
		}
		if t == "Sig" && v {
			return true, nil
		}
		kids := f.Key("Kids")
		if signed, err := hasSignature(&kids, t, v, depth+1, budget); signed || err != nil {
			return signed, err
		}
	}
	return false, nil
}
