package s3_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/edgar4/inkless/blob"
	"github.com/edgar4/inkless/blob/blobtest"
	_ "github.com/edgar4/inkless/blob/s3"
)

func TestConformance(t *testing.T) {
	base := os.Getenv("INKLESS_TEST_S3_URL")
	if base == "" {
		t.Skip("INKLESS_TEST_S3_URL not set")
	}
	blobtest.Run(t, func(t *testing.T) blob.Store {
		s, err := blob.Open(context.Background(), base)
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestOpenErrors(t *testing.T) {
	for _, u := range []string{
		"s3://",
		"s3://key:secret@bucket",
		"s3://bucket?color=blue",
		"s3://bucket?path_style=maybe",
	} {
		if _, err := blob.Open(context.Background(), u); err == nil {
			t.Errorf("%q accepted", u)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%q leaks credentials: %v", u, err)
		}
	}
}
