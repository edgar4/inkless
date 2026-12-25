package pdf

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"time"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

const mergeTimeout = 30 * time.Second

var mergeSlots = make(chan struct{}, 2)

// Merge checks the structure of each part, concatenates their pages in order
// and checks the result with Inspect. It returns the result and its page count. A
// single part is returned unchanged. At most two merges run at once and each
// is canceled after 30 seconds; a canceled ctx or timeout returns its error.
//
//nolint:contextcheck // Inspect is CPU-bound and bounded by l
func Merge(ctx context.Context, parts [][]byte, l Limits) (merged []byte, pages int, err error) {
	switch len(parts) {
	case 0:
		return nil, 0, ErrMalformed
	case 1:
		if pages, err = Inspect(parts[0], l); err != nil {
			return nil, 0, err
		}
		return parts[0], pages, nil
	}
	select {
	case mergeSlots <- struct{}{}:
		defer func() { <-mergeSlots }()
	case <-ctx.Done():
		return nil, 0, fmt.Errorf("merge: %w", ctx.Err())
	}
	rs := make([]io.ReadSeeker, len(parts))
	total := 0
	for i, p := range parts {
		if pages, err = structure(p, l); err != nil {
			return nil, 0, fmt.Errorf("part %d: %w", i+1, err)
		}
		if total += pages; total > l.MaxPages {
			return nil, 0, ErrTooManyPages
		}
		rs[i] = bytes.NewReader(p)
	}
	defer func() {
		if r := recover(); r != nil {
			merged, pages, err = nil, 0, ErrMalformed
		}
	}()
	conf := model.NewStatelessConfiguration()
	conf.ValidationMode = model.ValidationRelaxed
	var out bytes.Buffer
	mctx, cancel := context.WithTimeout(ctx, mergeTimeout)
	defer cancel()
	if err = api.MergeRaw(mctx, rs, &out, false, conf); err != nil {
		if cerr := mctx.Err(); cerr != nil {
			return nil, 0, fmt.Errorf("merge: %w", cerr)
		}
		return nil, 0, ErrMalformed
	}
	if pages, err = Inspect(out.Bytes(), l); err != nil {
		return nil, 0, err
	}
	return out.Bytes(), pages, nil
}
