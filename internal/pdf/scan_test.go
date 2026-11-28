package pdf

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/edgar4/inkless/internal/fixture"
)

func objStmPDF(t *testing.T, payload string) []byte {
	t.Helper()
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf("%%PDF-1.7\n1 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream\nendobj\ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n0\n%%%%EOF\n", z.Len(), z.Bytes()))
}

func TestInspectRejectsHostileStructure(t *testing.T) {
	valid := string(fixture.SyntheticPDF("Synthetic"))
	cases := map[string]string{
		"unterminated array":      strings.Replace(valid, "/MediaBox [0 0 595 842]", "/MediaBox [0 0 595 842", 1),
		"unterminated dictionary": strings.Replace(valid, "/BaseFont /Helvetica >>", "/BaseFont /Helvetica", 1),
		"deep arrays":             strings.Replace(valid, "/MediaBox [0 0 595 842]", "/MediaBox "+strings.Repeat("[", 100000), 1),
		"deep dictionaries":       strings.Replace(valid, "/MediaBox [0 0 595 842]", "/X "+strings.Repeat("<<", 100000), 1),
		"array in comment":        strings.Replace(valid, "endobj", "% 9 0 obj [\nendobj", 1),
		"endobj in string":        strings.Replace(valid, "/MediaBox", "/T (1 0 obj [ endobj) /MediaBox", 1),
		"endobj in stream":        strings.Replace(valid, "BT /F1", "[ endobj BT /F1", 1),
		"delimiter flood":         strings.Replace(valid, "BT /F1", strings.Repeat("[1 ", 20000)+"BT /F1", 1),
		"objstm unterminated":     string(objStmPDF(t, "1 0 [ 1 2 3")),
		"objstm endobj":           string(objStmPDF(t, "1 0 [ 1 2 endobj ] 5")),
		"objstm deep":             string(objStmPDF(t, "1 0 "+strings.Repeat("[", 5000)+strings.Repeat("]", 5000))),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				_, err := Inspect([]byte(in), DefaultLimits)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrMalformed) {
					t.Fatalf("got %v, want ErrMalformed", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Inspect did not return")
			}
		})
	}
}

func TestScanAcceptsObjectStream(t *testing.T) {
	if err := scan(objStmPDF(t, "1 0 << /A [1 2 3] /B (x) >>")); err != nil {
		t.Fatal(err)
	}
}
