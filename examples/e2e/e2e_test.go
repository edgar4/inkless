package main

import (
	"context"
	"testing"

	"github.com/edgar4/inkless/internal/testenv"
)

func TestEndToEnd(t *testing.T) {
	for _, driver := range testenv.Drivers() {
		t.Run(driver, func(t *testing.T) {
			if err := run(context.Background(), driver, "", t.Logf); err != nil {
				t.Fatal(err)
			}
		})
	}
}
