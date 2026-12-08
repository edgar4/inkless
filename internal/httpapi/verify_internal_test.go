package httpapi

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/edgar4/inkless/internal/service"
)

func TestVerifySlots(t *testing.T) {
	a := &api{verifySlots: make(chan struct{}, 1)}
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_, _, _ = a.withTimeout(context.Background(), func() any { close(started); <-release; return nil })
	}()
	<-started
	_, _, err := a.withTimeout(context.Background(), func() any { return nil })
	var se *service.Error
	if !errors.As(err, &se) || se.Status != 429 {
		t.Fatalf("second verification while the slot is taken: %v", err)
	}
	close(release)
	for range 100 {
		if status, _, err := a.withTimeout(context.Background(), func() any { return nil }); err == nil && status == 200 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("slot not released after the verification finished")
}
