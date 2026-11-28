// Command client shows an integration with a running Inkless using only the
// public client package: upload a PDF, create and issue a signing request,
// open a signer session and receive webhooks. All data is synthetic.
//
// Configuration: INKLESS_URL, INKLESS_API_KEY, INKLESS_WEBHOOK_SECRET and
// the PDF path as the only argument.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/edgar4/inkless/client"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: client FILE.pdf")
	}
	if err := run(context.Background(), os.Args[1]); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, pdfPath string) error {
	c := &client.Client{BaseURL: os.Getenv("INKLESS_URL"), APIKey: os.Getenv("INKLESS_API_KEY")}
	pdf, err := os.ReadFile(pdfPath) //nolint:gosec // path is an operator-supplied CLI argument
	if err != nil {
		return fmt.Errorf("read pdf: %w", err)
	}
	doc, err := c.UploadDocument(ctx, pdf, client.IdempotencyKey())
	if err != nil {
		return fmt.Errorf("upload: %w", err)
	}
	req, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
		DocumentID: doc.ID,
		Routing:    "sequential",
		ExpiresAt:  time.Now().Add(7 * 24 * time.Hour),
		Signers: []client.SignerInput{
			{Ref: "landlord", Name: "Alex Example", Email: "alex@example.test", Order: 1},
			{Ref: "tenant", Name: "Sam Sample", Email: "sam@example.test", Order: 2},
		},
	}, client.IdempotencyKey())
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	if req, err = c.Issue(ctx, req.ID, client.IdempotencyKey()); err != nil {
		return fmt.Errorf("issue: %w", err)
	}
	sess, err := c.CreateSession(ctx, req.ID, "landlord", client.CreateSession{
		Assertion: client.Assertion{Subject: "user-1", Email: "alex@example.test", Method: "password", AuthenticatedAt: time.Now()},
		ReturnURL: "https://app.example.test/after-signing",
	}, client.IdempotencyKey())
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	log.Printf("send the signer to %s", sess.URL)

	srv := &http.Server{
		Addr:              "127.0.0.1:9000",
		Handler:           webhookHandler(c, []string{os.Getenv("INKLESS_WEBHOOK_SECRET")}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err = srv.ListenAndServe(); err != nil {
		return fmt.Errorf("serve webhooks: %w", err)
	}
	return nil
}

func webhookHandler(c *client.Client, secrets []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		ev, err := client.VerifyWebhook(secrets, r.Header, body, time.Now())
		if err != nil {
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
		log.Printf("event %s for request %s", ev.Type, ev.RequestID) //nolint:gosec // event fields were authenticated by VerifyWebhook
		if ev.Type == client.EventRequestCompleted {
			final, aerr := c.Artifact(r.Context(), ev.RequestID, "final.pdf")
			if aerr != nil {
				http.Error(w, "fetch artifact", http.StatusBadGateway)
				return
			}
			log.Printf("sealed pdf: %d bytes", len(final)) //nolint:gosec // logs a length only
		}
		w.WriteHeader(http.StatusNoContent)
	})
}
