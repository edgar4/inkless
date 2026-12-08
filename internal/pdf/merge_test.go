package pdf

import (
	"context"
	"errors"
	"testing"

	"github.com/edgar4/inkless/internal/fixture"
)

func TestMerge(t *testing.T) {
	a, b := fixture.SyntheticPDF("A"), fixture.SyntheticPDF("B")
	m, pages, err := Merge(context.Background(), [][]byte{a, b, a}, DefaultLimits)
	if err != nil || pages != 3 {
		t.Fatalf("%d %v", pages, err)
	}
	if n, err := Inspect(m, DefaultLimits); err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	if m, pages, err := Merge(context.Background(), [][]byte{a}, DefaultLimits); err != nil || pages != 1 || &m[0] != &a[0] {
		t.Fatal(err)
	}
	if _, _, err := Merge(context.Background(), nil, DefaultLimits); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, _, err := Merge(context.Background(), [][]byte{a, b[:len(b)/2]}, DefaultLimits); !errors.Is(err, ErrMalformed) || err.Error() != "part 2: pdf is malformed" {
		t.Fatal(err)
	}
	if _, _, err := Merge(context.Background(), [][]byte{a, b}, Limits{MaxBytes: 1 << 20, MaxPages: 1}); !errors.Is(err, ErrTooManyPages) {
		t.Fatal(err)
	}
}

func TestMergeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a, b := fixture.SyntheticPDF("A"), fixture.SyntheticPDF("B")
	_, _, err := Merge(ctx, [][]byte{a, b}, DefaultLimits)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}
