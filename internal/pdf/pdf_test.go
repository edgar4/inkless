package pdf

import (
	"bytes"
	"errors"
	"fmt"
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

func buildPDF(objs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

func acroFormPDF(extra ...string) []byte {
	return buildPDF(append([]string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>",
	}, extra...)...)
}

func TestInspectNestedSignature(t *testing.T) {
	signed := acroFormPDF(
		"<< /FT /Sig /T (p) /Kids [5 0 R] >>",
		"<< /T (s) /V 6 0 R >>",
		"<< /Type /Sig /Filter /Adobe.PPKLite >>")
	if _, err := Inspect(signed, DefaultLimits); !errors.Is(err, ErrSigned) {
		t.Fatal(err)
	}
	unsigned := acroFormPDF("<< /FT /Sig /T (p) /Kids [5 0 R] >>", "<< /T (s) >>")
	if n, err := Inspect(unsigned, DefaultLimits); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestInspectDeepFields(t *testing.T) {
	objs := make([]string, 0, 40)
	for i := range 40 {
		objs = append(objs, fmt.Sprintf("<< /Kids [%d 0 R] >>", i+5))
	}
	if _, err := Inspect(acroFormPDF(objs...), DefaultLimits); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestInspectSharedKidsBudget(t *testing.T) {
	var objs []string
	const layers = 14
	for i := range layers {
		objs = append(objs, fmt.Sprintf("<< /Kids [%d 0 R %d 0 R] >>", i+5, i+5))
	}
	objs = append(objs, "<< /T (leaf) >>")
	if _, err := Inspect(acroFormPDF(objs...), DefaultLimits); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestInspectRejectsSealPlaceholder(t *testing.T) {
	b := fixture.SyntheticPDF("/ByteRange[0 ********** ********** **********]")
	if _, err := Inspect(b, DefaultLimits); !errors.Is(err, ErrUnsealable) {
		t.Fatalf("err = %v, want ErrUnsealable", err)
	}
}
