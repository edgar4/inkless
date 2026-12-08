package pdf

import (
	"bytes"
	"context"
	"testing"

	"github.com/edgar4/inkless/internal/fixture"
)

func FuzzInspect(f *testing.F) {
	valid := fixture.SyntheticPDF("Synthetic")
	f.Add(valid)
	f.Add(valid[:len(valid)/2])
	f.Add(bytes.ReplaceAll(valid, []byte("/Root"), []byte("/Rxot")))
	f.Add(append([]byte("%PDF-1.7\n/Encrypt "), valid...))
	f.Add([]byte("%PDF-"))
	f.Add([]byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF"))
	f.Add(bytes.Replace(valid, []byte("/MediaBox [0 0 595 842]"), []byte("/MediaBox [0 0 595 842"), 1))
	f.Add(bytes.Replace(valid, []byte("/MediaBox [0 0 595 842]"), append([]byte("/MediaBox "), bytes.Repeat([]byte("["), 50000)...), 1))
	f.Add([]byte("not a pdf"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		pages, err := Inspect(b, DefaultLimits)
		if err == nil && (pages < 1 || !bytes.HasPrefix(b, []byte("%PDF-"))) {
			t.Fatalf("accepted pages=%d for %.16q", pages, b)
		}
	})
}

func FuzzMerge(f *testing.F) {
	valid := fixture.SyntheticPDF("Synthetic")
	f.Add(valid)
	f.Add(valid[:len(valid)/2])
	f.Add([]byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF"))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, pages, err := Merge(context.Background(), [][]byte{valid, b}, DefaultLimits)
		if err != nil {
			return
		}
		if n, err := Inspect(m, DefaultLimits); err != nil || n != pages {
			t.Fatalf("merged result fails Inspect: pages=%d n=%d %v", pages, n, err)
		}
	})
}
