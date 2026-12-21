// Command client is a complete integration that uses only the public client
// package. It uploads a PDF, asks one signer to sign, brings them back to
// this app when they finish, and saves final.pdf and evidence.zip. All data
// is synthetic.
//
// Start inkless dev in the same folder, then run:
//
//	go run ./examples/client [FILE.pdf]
//
// Settings come from the environment or .inkless/dev.env. Start inkless dev
// with -webhook-url http://localhost:3000/webhooks to also receive and
// verify webhooks.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/edgar4/inkless/client"
)

func main() {
	path := "cmd/inkless/sample.pdf"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	pdf, err := os.ReadFile(path) //nolint:gosec // path is an operator-supplied CLI argument
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", "localhost:3000")
	if err != nil {
		log.Fatal(err)
	}
	link := func(u string) { log.Printf("open this link to sign: %s", u) } //nolint:gosec // G706: a URL from the Inkless API
	if err = run(context.Background(), client.FromEnv(), ln, "http://localhost:3000", pdf, link); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, c *client.Client, ln net.Listener, origin string, pdf []byte, link func(string)) error {
	req, err := c.StartSigning(ctx, pdf, client.CreateSigningRequest{
		Signers: []client.SignerInput{{Ref: "tenant", Name: "Sam Sample", Email: "sam@example.test"}},
	}, client.IdempotencyKey())
	if err != nil {
		return fmt.Errorf("start signing: %w", err)
	}
	sess, err := c.CreateSession(ctx, req.ID, "tenant", client.CreateSession{
		Assertion: client.Assertion{Subject: "user-1", Email: "sam@example.test", Method: "password", AuthenticatedAt: time.Now()},
		ReturnURL: origin + "/done",
	}, client.IdempotencyKey())
	if err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /done", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "Thanks for signing. You can close this tab.")
	})
	if secret := client.Getenv("INKLESS_WEBHOOK_SECRET"); secret != "" {
		mux.Handle("POST /webhooks", webhookHandler([]string{secret}))
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	link(sess.URL)
	if _, err = c.WaitForArtifacts(ctx, req.ID, time.Second); err != nil {
		return fmt.Errorf("wait for signing: %w", err)
	}
	for _, name := range []string{"final.pdf", "evidence.zip"} {
		b, aerr := c.Artifact(ctx, req.ID, name)
		if aerr != nil {
			return fmt.Errorf("download %s: %w", name, aerr)
		}
		if werr := os.WriteFile(name, b, 0o600); werr != nil { //nolint:gosec // G703: name is one of two constants
			return fmt.Errorf("save %s: %w", name, werr)
		}
		log.Printf("saved %s", name)
	}
	return nil
}

func webhookHandler(secrets []string) http.Handler {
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
		w.WriteHeader(http.StatusNoContent)
	})
}
