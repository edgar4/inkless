# Integration guide

The contract is [api/openapi.yaml](../api/openapi.yaml). The Go client is [`github.com/edgar4/inkless/client`](https://pkg.go.dev/github.com/edgar4/inkless/client). [examples/e2e](../examples/e2e/main.go) runs a complete synthetic flow with two signers.

## Setup

```bash
inkless serve
inkless apps create -name "My App (dev)" -origin http://localhost:3000 -webhook-url http://localhost:3000/hooks/inkless
```

`apps create` prints the application id, API key and webhook secret once. `apps rotate-key` replaces the API key immediately. `apps rotate-secret -overlap 24h` adds a new webhook secret; deliveries are signed with every unexpired secret, so receivers can switch within the overlap. In development mode, codes are written to the service log instead of emailed.

## Flow

1. `POST /v1/documents` with the PDF (`Content-Type: application/pdf`) and `X-Expected-SHA256`. Encrypted, already signed and oversize PDFs are rejected.
2. `POST /v1/signing-requests` with signers (`ref`, `name`, `email`, `order`), `routing` (`parallel` or `sequential`), `expires_at`, and your opaque `external_ref` and `metadata`.
3. `POST /v1/signing-requests/{id}/issue`. From here nothing in the request can change; revoke it and create a new one instead.
4. When a signer is `ready` and logged in to your application, `POST /v1/signing-requests/{id}/signers/{ref}/sessions` with your assertion about them (`subject`, `email`, `method`, `authenticated_at`) and a `return_url` on an allowed origin. The assertion email must equal the signer's email. Redirect the browser to the returned `url` straight away: it opens once and expires in 10 minutes.
5. Inkless emails the signer a code, shows the stored PDF, collects consent and the signature or decline, then redirects to `return_url?request_id=...&outcome=signed|declined`. Treat that redirect as a hint only; state comes from events or `GET`.
6. After `request.completed`, download `final.pdf` and `evidence.zip` from `GET /v1/signing-requests/{id}/artifacts/{name}`.

## Idempotency

Every POST needs an `Idempotency-Key` (1-255 characters, kept for 24 hours). Use a fresh key per operation and reuse it only to retry that operation.

- Same key, same method, path, `Content-Type`, `X-Expected-SHA256` and body: the stored response is returned with `Idempotent-Replayed: true`. That includes stored 4xx responses.
- Same key, different request: `422 idempotency_key_reused`.
- Same key while the first call is still running: `409 idempotency_in_progress`; retry later.
- 5xx responses are not stored; retry with the same key.

`409 conflict` means a concurrent change won repeatedly; retry with the same key.

## Webhooks

Each event is POSTed to the application's webhook URL, signed as [Standard Webhooks](https://www.standardwebhooks.com/) (`webhook-id`, `webhook-timestamp`, `webhook-signature`). Delivery is at least once and in sequence order per request; `request.completed` is sent only once the artifacts exist.

Verify each delivery with `client.VerifyWebhook(secrets, r.Header, body, time.Now())`, then:

- dedupe by event `id`;
- ignore an event whose `sequence` is not above the last one stored for that request;
- on a gap, `GET /v1/signing-requests/{id}` and store its state and `sequence`;
- answer 2xx quickly. Anything else, including redirects, is retried with exponential backoff (10 seconds doubling, at most 6 hours apart) for 72 hours. `GET /v1/webhook-deliveries?state=failed` lists deliveries that gave up.

## Reconciliation

Webhooks can be lost on your side. Poll `GET /v1/signing-requests?updated_since=...`, following `next_cursor`, and store the last `updated_at` you processed. Requests are ordered by `(updated_at, id)`.

## Go client

```go
c := &client.Client{BaseURL: "https://sign.example.test", APIKey: apiKey}
doc, err := c.UploadDocument(ctx, pdf, client.IdempotencyKey())
r, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
	DocumentID: doc.ID, Routing: "parallel", ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	Signers: []client.SignerInput{{Ref: "buyer", Name: "Synthetic Buyer", Email: "buyer@example.test", Order: 1}},
}, client.IdempotencyKey())
r, err = c.Issue(ctx, r.ID, client.IdempotencyKey())
```

Store the idempotency key with the operation if you may retry it after a crash. API errors are `*client.Error` with `Status`, `Code` and `Message`.

## Verification

Verify packages offline with `inkless verify` or the `verify` package and your pinned key-list root ([verification.md](verification.md)). `POST /v1/verify` runs the same checks on the service with its own published trust data, but transmits the files.

## Contract changes

Changes to the API, event or CLI contract from the I2 handoff:

| Version | Change | Reason |
|---|---|---|
| v0.1.0-rc.1 | `inkless app create` became `inkless apps create`, with `list`, `update`, `rotate-key` and `rotate-secret`. `inkless keys dev-init` was removed. | Applications and keys are managed in the database by CLI commands, with no config files ([ADR 0010](adr/0010-configuration.md)). |
| v0.1.0-rc.1 | `INKLESS_ENV`, `INKLESS_KEYS_DIR`, `INKLESS_BASE_URL` and `INKLESS_SECRET` were removed. `INKLESS_PUBLIC_URL`, `INKLESS_KMS_KEY` and `INKLESS_SMTP_URL` were added. | Minimal configuration; development mode is inferred from a local public URL ([ADR 0010](adr/0010-configuration.md)). |
| v0.1.0-rc.1 | The default database is SQLite. `INKLESS_DATABASE_URL` selects `sqlite:`, `postgres://` or `mysql://`. | Zero-setup start, and storage independent of one database ([ADR 0009](adr/0009-storage-drivers.md)). |
| v0.1.0-rc.1 | Concurrent writes that lose repeatedly return `409 conflict`. | Optimistic concurrency replaced row locks ([ADR 0009](adr/0009-storage-drivers.md)). |
| v0.1.0-rc.1 | The idempotency request fingerprint includes `Content-Type`. | A call rejected for its `Content-Type` and retried with a corrected one is a different request, not a replay of the stored 415. |
| v0.1.0-rc.1 | Seals use `/SubFilter /ETSI.CAdES.detached`, with no `signing-time` attribute. Production seal keys are ECDSA P-256. | Strict PAdES baseline ([ADR 0007](adr/0007-strict-pades.md), [ADR 0008](adr/0008-one-kms-key.md)). Packages built earlier still verify. |

The HTTP endpoints, request and response shapes, and event types and payloads are unchanged.
