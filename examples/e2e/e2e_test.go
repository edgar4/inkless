package main

import (
	"context"
	"errors"
	"testing"

	"github.com/edgar4/inkless/internal/testenv"
)

func TestEndToEnd(t *testing.T) {
	err := run(context.Background(), t.Logf)
	if errors.Is(err, testenv.ErrNoDatabase) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
}
