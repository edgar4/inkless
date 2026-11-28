package postgres_test

import (
	"testing"

	"github.com/edgar4/inkless/internal/testenv"
)

func TestConformance(t *testing.T) { testenv.Conformance(t, "postgres") }
