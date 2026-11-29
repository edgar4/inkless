package pdf

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

// Merge checks each part with Inspect, concatenates their pages in order and
// checks the result against l. It returns the result and its page count. A
// single part is returned unchanged.
func Merge(parts [][]byte, l Limits) (merged []byte, pages int, err error) {
	switch len(parts) {
	case 0:
		return nil, 0, ErrMalformed
	case 1:
		if pages, err = Inspect(parts[0], l); err != nil {
			return nil, 0, err
		}
		return parts[0], pages, nil
	}
	rs := make([]io.ReadSeeker, len(parts))
	total := 0
	for i, p := range parts {
		if pages, err = Inspect(p, l); err != nil {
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
	if api.MergeRaw(context.Background(), rs, &out, false, conf) != nil {
		return nil, 0, ErrMalformed
	}
	if pages, err = Inspect(out.Bytes(), l); err != nil {
		return nil, 0, err
	}
	return out.Bytes(), pages, nil
}
