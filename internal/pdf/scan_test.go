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
	return objStmPDFWith(t, payload, "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode")
}

func objStmPDFWith(t *testing.T, payload, dict string) []byte {
	t.Helper()
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	if _, err := zw.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return []byte(fmt.Sprintf("%%PDF-1.7\n1 0 obj\n<< %s /Length %d >>\nstream\n%s\nendstream\nendobj\ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n0\n%%%%EOF\n", dict, z.Len(), z.Bytes()))
}

func TestInspectRejectsHostileStructure(t *testing.T) {
	valid := string(fixture.SyntheticPDF("Synthetic"))
	bad := "1 0 [ 1 2 3"
	cases := map[string]string{
		"unterminated array":        strings.Replace(valid, "/MediaBox [0 0 595 842]", "/MediaBox [0 0 595 842", 1),
		"unterminated dictionary":   strings.Replace(valid, "/BaseFont /Helvetica >>", "/BaseFont /Helvetica", 1),
		"deep arrays":               strings.Replace(valid, "/MediaBox [0 0 595 842]", "/MediaBox "+strings.Repeat("[", 100000), 1),
		"deep dictionaries":         strings.Replace(valid, "/MediaBox [0 0 595 842]", "/X "+strings.Repeat("<<", 100000), 1),
		"array in comment":          strings.Replace(valid, "endobj", "% 9 0 obj [\nendobj", 1),
		"endobj in string":          strings.Replace(valid, "/MediaBox", "/T (1 0 obj [ endobj) /MediaBox", 1),
		"endobj in stream":          strings.Replace(valid, "BT /F1", "[ endobj BT /F1", 1),
		"delimiter flood":           strings.Replace(valid, "BT /F1", strings.Repeat("[1 ", 20000)+"BT /F1", 1),
		"objstm unterminated":       string(objStmPDF(t, "1 0 [ 1 2 3")),
		"objstm endobj":             string(objStmPDF(t, "1 0 [ 1 2 endobj ] 5")),
		"objstm name escape":        string(objStmPDFWith(t, bad, "/Type /Obj#53tm /N 1 /First 4 /Filter /FlateDecode")),
		"objstm key escape":         string(objStmPDFWith(t, bad, "/T#79pe /ObjStm /N 1 /First 4 /Filter /FlateDecode")),
		"objstm indirect type":      string(objStmPDFWith(t, bad, "/Type 5 0 R /N 1 /First 4 /Filter /FlateDecode")),
		"objstm type after comment": string(objStmPDFWith(t, bad, "/Type %x\n/ObjStm /N 1 /First 4 /Filter /FlateDecode")),
		"objstm escaped filter":     string(objStmPDFWith(t, bad, "/Type /ObjStm /N 1 /First 4 /Filter /Flate#44ecode")),
		"objstm double filter":      string(objStmPDFWith(t, bad, "/Type /ObjStm /N 1 /First 4 /Filter [/FlateDecode /FlateDecode]")),
		"objstm decode parms":       string(objStmPDFWith(t, bad, "/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /DecodeParms << /Predictor 12 >>")),
		"objstm deep":               string(objStmPDF(t, "1 0 "+strings.Repeat("[", 5000)+strings.Repeat("]", 5000))),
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
				if scan([]byte(in)) == nil {
					t.Fatal("the byte-level scan accepted it")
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

func TestScanAcceptsArrayFilter(t *testing.T) {
	if err := scan(objStmPDFWith(t, "1 0 << /A 1 >>", "/Type /ObjStm /N 1 /First 4 /Filter [/FlateDecode]")); err != nil {
		t.Fatal(err)
	}
}
