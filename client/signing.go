package client

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrRequestEnded is returned by WaitForArtifacts when a request is declined,
// expires or is revoked, so it will never have artifacts.
var ErrRequestEnded = errors.New("inkless: the request ended without being completed")

// StartSigning uploads pdf, creates the request described by in and issues
// it. It derives one idempotency key per step from key, so calling it again
// within 24 hours with the same key and identical arguments, for example
// after a crash, resumes where it stopped and returns the same request. Use
// a key that names this signing operation in your app, such as
// "contract-1042-v1", of at most 240 bytes. An empty key makes the call
// non-retryable.
func (c *Client) StartSigning(ctx context.Context, pdf []byte, in CreateSigningRequest, key string) (*SigningRequest, error) { //nolint:gocritic // hugeParam: matches CreateSigningRequest
	if key == "" {
		key = IdempotencyKey()
	}
	doc, err := c.UploadDocument(ctx, pdf, key+".upload")
	if err != nil {
		return nil, err
	}
	in.DocumentID = doc.ID
	r, err := c.CreateSigningRequest(ctx, in, key+".create")
	if err != nil {
		return nil, err
	}
	return c.Issue(ctx, r.ID, key+".issue")
}

// WaitForArtifacts polls request id every interval (two seconds if zero)
// until final.pdf and evidence.zip can be downloaded, and returns the
// request. It returns ErrRequestEnded with the request if it ends without
// being completed. On other errors it returns the last request it read, if
// any.
func (c *Client) WaitForArtifacts(ctx context.Context, id string, interval time.Duration) (*SigningRequest, error) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var last *SigningRequest
	for {
		r, err := c.GetSigningRequest(ctx, id)
		if err != nil {
			return last, err
		}
		last = r
		switch {
		case r.ArtifactsReady:
			return r, nil
		case r.State == StateDeclined || r.State == StateExpired || r.State == StateRevoked:
			return r, ErrRequestEnded
		}
		select {
		case <-ctx.Done():
			return r, fmt.Errorf("inkless: wait for %s: %w", id, ctx.Err())
		case <-t.C:
		}
	}
}
