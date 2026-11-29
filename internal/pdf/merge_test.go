package pdf

import (
	"errors"
	"testing"

	"github.com/edgar4/inkless/internal/fixture"
)

func TestMerge(t *testing.T) {
	a, b := fixture.SyntheticPDF("A"), fixture.SyntheticPDF("B")
	m, pages, err := Merge([][]byte{a, b, a}, DefaultLimits)
	if err != nil || pages != 3 {
		t.Fatalf("%d %v", pages, err)
	}
	if n, err := Inspect(m, DefaultLimits); err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	if m, pages, err := Merge([][]byte{a}, DefaultLimits); err != nil || pages != 1 || &m[0] != &a[0] {
		t.Fatal(err)
	}
	if _, _, err := Merge(nil, DefaultLimits); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, _, err := Merge([][]byte{a, b[:len(b)/2]}, DefaultLimits); !errors.Is(err, ErrMalformed) || err.Error() != "part 2: pdf is malformed" {
		t.Fatal(err)
	}
	if _, _, err := Merge([][]byte{a, b}, Limits{MaxBytes: 1 << 20, MaxPages: 1}); !errors.Is(err, ErrTooManyPages) {
		t.Fatal(err)
	}
}
