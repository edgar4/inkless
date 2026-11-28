# Integration guide

The contract is [api/openapi.yaml](../api/openapi.yaml). The Go client is `github.com/edgar4/inkless/client`. A complete synthetic flow is in [examples/e2e](../examples/e2e/main.go).

## Run locally

```bash
docker compose up --build
docker compose exec inkless /inkless app create -name "My App (dev)" -origin http://localhost:3000 -webhook-url http://host.docker.internal:3000/hooks/inkless
```

`app create` prints the API key and webhook secret once. Set `INKLESS_PORT` if 8080 is taken. In development, codes are written to the service log instead of emailed, and timestamps come from a built-in test TSA. The development stack is not a production deployment: `serve` refuses dev keys unless `INKLESS_ENV=development`, and KMS signing arrives in I3.

## Flow

1. `POST /v1/documents` with the PDF and `X-Expected-SHA256`.
2. `POST /v1/signing-requests` with signers (`ref`, `name`, `email`, `order`), `routing`, `expires_at`, and your opaque `external_ref` and `metadata`.
3. `POST /v1/signing-requests/{id}/issue`. From here nothing in the request can change; revoke and create a new one instead.
4. When a signer is `ready` and logged in to your application, `POST .../signers/{ref}/sessions` with your assertion about them and a `return_url` on an allowed origin. Redirect the browser to the returned `url` straight away: it opens once and expires in 10 minutes.
5. Inkless emails the signer a code, shows the stored PDF, collects consent and the signature or decline, then redirects to `return_url?request_id=...&outcome=signed|declined`. Treat that redirect as a hint only; state comes from events or `GET`.
6. After `request.completed`, download `final.pdf` and `evidence.zip`.

Every POST needs a fresh `Idempotency-Key`; reuse it only to retry the same call.

## Events

Verify each delivery with `client.VerifyWebhook(secrets, r.Header, body, time.Now())`, then:

- dedupe by event `id`;
- ignore an event whose `sequence` is not above the last one stored for that request;
- on a gap, `GET /v1/signing-requests/{id}` and store its state and `sequence`;
- answer 2xx quickly. Anything else is retried with exponential backoff for 72 hours. `GET /v1/webhook-deliveries?state=failed` lists what gave up.

Reconcile periodically with `GET /v1/signing-requests?updated_since=...`, following `next_cursor`.

## Verification

Verify packages offline with `inkless verify` and your pinned key-list root (see [verification.md](verification.md)). `POST /v1/verify` does the same on the service but transmits the files.
