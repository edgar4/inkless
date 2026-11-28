package client_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/edgar4/inkless/client"
)

// ExampleClient creates a client, uploads a PDF, creates and issues a signing
// request and starts a signing session for one signer.
func ExampleClient() {
	ctx := context.Background()
	c := &client.Client{
		BaseURL: "https://inkless.example.test",
		APIKey:  "ik_live_example",
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}

	pdf := []byte("%PDF-1.7 ...")
	doc, err := c.UploadDocument(ctx, pdf, client.IdempotencyKey())
	if err != nil {
		log.Fatal(err)
	}

	req, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
		DocumentID: doc.ID,
		Signers:    []client.SignerInput{{Ref: "signer-1", Name: "Alex Example", Email: "alex@example.test"}},
		Routing:    "parallel",
		ExpiresAt:  time.Now().AddDate(0, 0, 14),
	}, client.IdempotencyKey())
	if err != nil {
		log.Fatal(err)
	}

	if req, err = c.Issue(ctx, req.ID, client.IdempotencyKey()); err != nil {
		var apiErr *client.Error
		if errors.As(err, &apiErr) {
			log.Fatalf("api error %d %s", apiErr.Status, apiErr.Code)
		}
		log.Fatal(err)
	}

	sess, err := c.CreateSession(ctx, req.ID, "signer-1", client.CreateSession{
		Assertion: client.Assertion{
			Subject:         "user-42",
			Email:           "alex@example.test",
			Method:          "password",
			AuthenticatedAt: time.Now(),
		},
		ReturnURL: "https://app.example.test/signed",
	}, client.IdempotencyKey())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("send the signer to", sess.URL)
}

// ExampleVerifyWebhook signs a webhook body the way Inkless does and verifies
// it as a receiver would.
func ExampleVerifyWebhook() {
	secrets := []string{"whsec_" + base64.StdEncoding.EncodeToString([]byte("example-only"))}
	body := []byte(`{"id":"evt_1","type":"request.issued","sequence":1}`)
	sentAt := time.Unix(1_800_000_000, 0)

	sig, err := client.SignWebhook(secrets, "evt_1", sentAt, body)
	if err != nil {
		log.Fatal(err)
	}
	h := http.Header{}
	h.Set("webhook-id", "evt_1")
	h.Set("webhook-timestamp", strconv.FormatInt(sentAt.Unix(), 10))
	h.Set("webhook-signature", sig)

	ev, err := client.VerifyWebhook(secrets, h, body, sentAt.Add(time.Minute))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ev.ID, ev.Type, ev.Sequence)

	_, err = client.VerifyWebhook(secrets, h, append(body, ' '), sentAt)
	fmt.Println(errors.Is(err, client.ErrWebhookSignature))
	// Output:
	// evt_1 request.issued 1
	// true
}
