package pdf

import (
	"errors"
	"testing"

	"github.com/edgar4/inkless/internal/fixture"
)

func TestInspectLimits(t *testing.T) {
	b := fixture.SyntheticPDF("Synthetic")
	if n, err := Inspect(b, DefaultLimits); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := Inspect(b, Limits{MaxBytes: 10, MaxPages: 1}); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := Inspect(b, Limits{MaxBytes: 1 << 20, MaxPages: 0}); !errors.Is(err, ErrTooManyPages) {
		t.Fatal(err)
	}
	if _, err := Inspect(b[:len(b)/2], DefaultLimits); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}
