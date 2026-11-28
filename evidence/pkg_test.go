package evidence

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func zipOf(t *testing.T, names ...string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(strings.Repeat("a", 100)))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadZipRejects(t *testing.T) {
	l := Limits{MaxFiles: 3, MaxFileSize: 50, MaxTotalSize: 1000}
	big := Limits{MaxFiles: 3, MaxFileSize: 1000, MaxTotalSize: 150}
	for name, c := range map[string]struct {
		zip []byte
		l   Limits
	}{
		"traversal": {zipOf(t, "../x"), big},
		"absolute":  {zipOf(t, "/x"), big},
		"unclean":   {zipOf(t, "a/./b"), big},
		"duplicate": {zipOf(t, "a", "a"), big},
		"too many":  {zipOf(t, "a", "b", "c", "d"), big},
		"file size": {zipOf(t, "a"), l},
		"total":     {zipOf(t, "a", "b"), big},
	} {
		if _, err := ReadZip(c.zip, c.l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ReadZip(zipOf(t, "keys/a"), big); err != nil {
		t.Errorf("valid nested name rejected: %v", err)
	}
}
