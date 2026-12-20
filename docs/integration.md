# Integration guide

For developers connecting an application to Inkless. This page covers setup, the signing flow, idempotency, webhooks, reconciliation, the Go client, and changes to the contract.

The contract is [api/openapi.yaml](https://github.com/edgar4/inkless/blob/main/api/openapi.yaml). The Go client is [`github.com/edgar4/inkless/client`](https://pkg.go.dev/github.com/edgar4/inkless/client). [examples/e2e](https://github.com/edgar4/inkless/blob/main/examples/e2e/main.go) runs a complete synthetic flow with two signers.

## Setup

```bash
inkless serve
inkless apps create -name "My App (dev)" -origin http://localhost:3000 -webhook-url http://localhost:3000/hooks/inkless
```

`apps create` prints the application id, API key and webhook secret once. `apps rotate-key` replaces the API key immediately. `apps rotate-secret -overlap 24h` adds a new webhook secret; deliveries are signed with every unexpired secret, so receivers can switch within the overlap. In development mode, codes are written to the service log instead of emailed.

## Default email code flow

For the optional application session flow, see [Reuse a verified login and review](#reuse-a-verified-login-and-review).

1. `POST /v1/documents` with the PDF (`Content-Type: application/pdf`) and `X-Expected-SHA256`. Encrypted, already signed and oversize PDFs are rejected. To sign several PDFs as one document, send them as `pdf` parts of a `multipart/form-data` body (`client.UploadDocuments`); Inkless merges them in order. `inkless merge` does the same locally.
2. `POST /v1/signing-requests` with signers (`ref`, `name`, `email`, `order`), `routing` (`parallel` or `sequential`), `expires_at`, and your opaque `external_ref` and `metadata`.
3. `POST /v1/signing-requests/{id}/issue`. From here nothing in the request can change; revoke it and create a new one instead.
4. When a signer is `ready` and logged in to your application, `POST /v1/signing-requests/{id}/signers/{ref}/sessions` with your assertion about them (`subject`, `email`, `method`, `authenticated_at`) and a `return_url` on an allowed origin. The assertion email must equal the signer's email. Redirect the browser to the returned `url` straight away. It expires in 10 minutes. Opening it shows a short page with a button; only that button (a POST) uses the link, so mail scanners and link previews cannot use it up. Each signer may open at most 10 session links per request; links never opened do not count (`429 too_many_sessions`).
5. Inkless emails the signer a code, shows the stored PDF, collects consent and the signature or decline, then shows a finished page whose Continue link goes to `return_url?request_id=...&outcome=signed|declined`. Treat that as a hint only; state comes from events or `GET`. Signing is refused until the signer has opened the full document from the signing page; the embedded preview does not count. After 10 failed codes across all sessions, the signer is locked for that request (`423 signer_locked`). The session, code and failure counters reset 24 hours after the signer's last counted activity; revoke and reissue to unlock sooner.
   The signer can expand **Draw your signature** before consenting. Leave it empty to sign without a mark. Inkless collects strokes only on submission and prints them on the signing summary. Your application needs no new fields or API calls. Anyone with the completed PDF can see the marks. Restrict access to both downloads.
6. After `request.completed`, download `final.pdf` and `evidence.zip` from `GET /v1/signing-requests/{id}/artifacts/{name}`.

## Placing signatures

Upgrade the server and Go module to v0.3.0 or later. Call `in.SetSignatureFields(fields)` before creating the request. This selects consent `v2` and stores `metadata.signature_fields`. Older servers reject v2. Each signer draws once and consents to printing that mark at every assigned location and on the summary. Drawing requires JavaScript. Requests using the default v1 consent still support signing without a drawing.

```json
{"consent_version":"v2","metadata":{"signature_fields":[{"signer":"buyer","page":2,"x":1000,"y":7500,"width":2500,"height":600}]}}
```

Use the signer ref and a one-based page number. Coordinates start at the top left of the visible page after rotation. Divide horizontal values by 10,000 for the fraction of page width, and vertical values by 10,000 for the fraction of page height. Keep all rectangles on the page, at least 500 wide and 100 high. Use 1–50 non-overlapping fields and include every signer. The 8 KiB metadata limit still applies. The layout is frozen at creation and recorded in the issued event.

## Reuse a verified login and review

Use `app_session` on a new request only if your application authenticates signers and displays the exact issued PDF. Choose consent v3 for summary signing or v4 for assigned fields. The default email_code policy and existing requests retain independent email verification.

After showing all pages, match the displayed file digest with the issued PDF. On the signer's action, set assertion.assurance to app_session for a verified email account or app_review for review alone. Supply the original login time, never a token refresh time. Inkless requires a code for app_review, future or stale logins and limits trusted signing to 30 minutes from login. Missing review requires opening the PDF in Inkless.

Redirect the authenticated browser directly to the single-use URL including its fragment. It requires JavaScript, expires in two minutes and grants access to signing. Never email or log it. Someone with access to that session can sign without a second inbox check. Inkless records the application assertion, actual verification method and explicit consent in the evidence.

## Idempotency

Every POST needs an `Idempotency-Key` (1-255 characters, kept for 24 hours). Use a fresh key per operation and reuse it only to retry that operation.

- Same key, same method, path, `Content-Type`, `X-Expected-SHA256` and body: the stored response is returned with `Idempotent-Replayed: true`. That includes stored 4xx responses.
- Same key, different request: `422 idempotency_key_reused`.
- Same key while the first call is still running: `409 idempotency_in_progress`; retry later. A key still in progress after 5 minutes, for example because the instance crashed, is taken over by the next retry, which then runs the operation.
- 5xx and `409 conflict` responses are not stored; retry with the same key. `409 conflict` means a concurrent change won repeatedly.

## Webhooks

Each event is POSTed to the application's webhook URL, signed as [Standard Webhooks](https://www.standardwebhooks.com/) (`webhook-id`, `webhook-timestamp`, `webhook-signature`). Delivery is at least once and in sequence order per request; `request.completed` is sent only once the artifacts exist.

Verify each delivery with `client.VerifyWebhook(secrets, r.Header, body, time.Now())`, then:

- dedupe by event `id`;
- ignore an event whose `sequence` is not above the last one stored for that request;
- on a gap, `GET /v1/signing-requests/{id}` and store its state and `sequence`;
- answer 2xx quickly. Anything else, including redirects, is retried with exponential backoff (10 seconds doubling, at most 6 hours apart) for 72 hours. `GET /v1/webhook-deliveries?state=failed` lists deliveries that gave up.

## Reconciliation

Webhooks can be lost on your side. Poll `GET /v1/signing-requests?updated_since=...`, following `next_cursor`, and store the last `updated_at` you processed. Requests are ordered by `(updated_at, id)`. Start each poll a margin before the stored value (for example 5 minutes): a transaction that committed late can carry an `updated_at` slightly older than one you already saw. Deduplicate by `id` and `sequence`.

## Go client

```go
c := client.New("https://sign.example.test", apiKey)
doc, err := c.UploadDocument(ctx, pdf, client.IdempotencyKey())
r, err := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
	DocumentID: doc.ID, Routing: client.RoutingParallel, ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	Signers: []client.SignerInput{{Ref: "buyer", Name: "Synthetic Buyer", Email: "buyer@example.test", Order: 1}},
}, client.IdempotencyKey())
r, err = c.Issue(ctx, r.ID, client.IdempotencyKey())
```

Store the idempotency key with the operation if you may retry it after a crash. API errors are `*client.Error` with `Status`, `Code` and `Message`; methods return `nil` with any error. [examples/client](https://github.com/edgar4/inkless/blob/main/examples/client/main.go) is a complete integration that uses only the `client` package, including the webhook handler.

## CLI

`inkless api` wraps the read calls and revoke for support and scripts. It talks to `INKLESS_API_URL` (default `http://127.0.0.1:8080`) with `INKLESS_API_KEY` and prints JSON:

```bash
inkless api get REQUEST_ID
inkless api list -since 2026-11-01T00:00:00Z
inkless api artifact -out final.pdf REQUEST_ID final.pdf
inkless api deliveries
inkless api revoke -reason "sent by mistake" REQUEST_ID
```

## Verification

Verify packages offline with `inkless verify` or the `verify` package and your pinned key-list root ([verification.md](verification.md)). `POST /v1/verify` runs the same checks on the service with its own published trust data, but transmits the files. When the service is already running as many verifications as it allows, it answers `429 verify_busy`; retry later.

## Contract changes

Changes to the API, event or CLI contract, newest first:

| Version | Change | Reason |
|---|---|---|
| v0.4.0 | New requests can opt into `app_session` with consent v3 or v4. | Reuse a verified login and PDF review while recording the verification source. |
| v0.3.0 | Consent v2 accepts signature locations in metadata and records them on request.issued. | Print marks where each signer agreed. |
| v0.2.0 | Upgrade verifiers before servers. All new packages use `inkless-evidence/2`. The verifier also reads v1. The optional `signer.signed` drawing lives in the evidence. Webhooks and API endpoints are unchanged. | [Printable signatures](adr/0012-printed-signatures.md). |
| v0.2.0 | Operators: `INKLESS_SIGNING_KEY` replaces `INKLESS_KMS_KEY`; use `awskms:<key id>` for an existing KMS key. `serve` refuses to start while `INKLESS_KMS_KEY` is set. `inkless keys add` and `keys csr` take `-key URL` instead of `-kms KEY_ID`. New providers: OpenBao or Vault Transit (`transit://`) and key files (`file:`). | Production without AWS ([ADR 0011](adr/0011-key-providers.md)). |
| v0.2.0 | New `inkless api get`, `list`, `artifact`, `deliveries` and `revoke`. | Inspect requests, fetch artifacts and revoke without writing code. |
| v0.2.0 | Session links count toward the 10 per signer only once opened. Session, code-send and failed-code counters reset 24 hours after the signer's last counted activity, so `423 signer_locked` and `429 too_many_sessions` are no longer permanent; counters stored by earlier versions start from zero. An idempotency key left in progress for 5 minutes is taken over by the next retry. New `429 verify_busy` on `POST /v1/verify`. | Signers could be locked out for good, and a crash held a key for 24 hours. Verification was unbounded. |
| v0.2.0 | Operators: production webhooks no longer reach private (10/8, 172.16/12, 192.168/16, fc00::/7) or shared (100.64/10) addresses, or `fd00:ec2::254`. Set `INKLESS_WEBHOOK_PRIVATE=true` for receivers on an internal network. New `inkless blobs gc`. S3 uploads overwrite instead of checking first. | SSRF into internal networks and the AWS IPv6 metadata endpoint. Unreferenced blobs were never removed, and a damaged blob was never repaired. |
| v0.2.0 | `signer.viewed` is recorded only when the signer opens the full document from the signing page, not when the embedded preview loads. | Browsers may render none or only the first page of an embedded PDF. |
| v0.2.0 | Operators: development mode on a non-loopback `INKLESS_ADDR` needs `INKLESS_DEV=true`. Development mode refuses a database that holds published production keys. `serve` refuses a seal certificate that is expired, a CA, lacks the document-signing key usage or does not chain to the published seal roots. | A container started without production settings ran with synthetic keys on all interfaces; certificate problems surfaced only at verification. |
| v0.1.0 | `POST /v1/documents` also accepts `multipart/form-data` with several `pdf` parts and stores them merged in order. New `client.UploadDocuments` and `inkless merge`. | Signing several PDFs as one document. |
| v0.1.0 | Operators: in development mode, `INKLESS_SMTP_URL` may name a relay without TLS on any host. `docker compose up` sends mail to Mailpit instead of the log. | A mail catcher in another container is not on loopback. Production still requires TLS. |
| v0.1.0 | The module requires Go 1.27. | `digitorus/pdfsign` v1.0.0 and the current `digitorus/pkcs7` require it ([ADR 0001](adr/0001-pdf-signing-and-validation.md#version-pin)). |
| v0.1.0 | Operators: new `INKLESS_BLOB_URL` (default `file:blobs`; `s3://...` for S3-compatible stores) selects where PDFs and artifacts are stored. The API is unchanged. | PDFs and artifacts moved out of the database into a content-addressed blob store; multi-instance deployments need S3. Migrations are automatic, and existing rows keep working. See [operations](operations.md#document-storage). |
| v0.1.0-rc.2 | The session link opens an interstitial page; only its POST consumes the link. After signing, the signer sees a finished page with a Continue link to `return_url` instead of an immediate redirect. | Mail scanners used up single-use links on GET. The ceremony CSP's `form-action 'self'` also applies to redirects after a form post. |
| v0.1.0-rc.2 | New errors: `423 signer_locked`, `429 too_many_sessions`, `409 document_not_viewed`, `409 request_expired` (revoke after expiry), `504 verify_timeout`. `POST /v1/verify` accepts at most 64 MiB. | Per-signer limits on sessions, code sends and failed codes; signing requires a recorded document view; bounded verification. |
| v0.1.0-rc.2 | A `409 conflict` response releases its idempotency key, so the same key can be retried. | A conflict is transient, so storing it would make a retry under the same key impossible. |
| v0.1.0-rc.2 | Each webhook payload's `request` snapshot reflects the state at that event, including its `sequence`. | Snapshots were built once per batch, so earlier events carried later state. |
| v0.1.0-rc.2 | `verify` binds the seal certificate's key to a key-list entry valid at the timestamp time. A seal whose key is not in the key list is `indeterminate`. The seal certificate needs the digitalSignature or contentCommitment key usage. | The seal and evidence share one key ([ADR 0008](adr/0008-one-kms-key.md)), so a compromised key must also fail the seal. Packages from v0.1.0-rc.1 development keys verify with the seal `indeterminate`. |
| v0.1.0-rc.2 | `client.New` sets a 30-second timeout. Client methods return `nil` with every error. The `evidence` package no longer exports the producer functions (`Build`, `Assemble`, `SignJWS`, `SignKeyList`, `Link`, `NewManifest`, `WriteZip`). | A minimal public API; producing packages is the service's job. |
| v0.1.0-rc.2 | Development mode listens on `127.0.0.1:8080` by default. `INKLESS_TRUST_PROXY` must be a boolean. Production requires an https TSA URL and an SMTP relay with TLS. | Secure defaults. |
| v0.1.0-rc.1 | `inkless app create` became `inkless apps create`, with `list`, `update`, `rotate-key` and `rotate-secret`. `inkless keys dev-init` was removed. | Applications and keys are managed in the database by CLI commands, with no config files ([ADR 0010](adr/0010-configuration.md)). |
| v0.1.0-rc.1 | `INKLESS_ENV`, `INKLESS_KEYS_DIR`, `INKLESS_BASE_URL` and `INKLESS_SECRET` were removed. `INKLESS_PUBLIC_URL`, `INKLESS_KMS_KEY` and `INKLESS_SMTP_URL` were added. | Minimal configuration; development mode is inferred from a local public URL ([ADR 0010](adr/0010-configuration.md)). |
| v0.1.0-rc.1 | The default database is SQLite. `INKLESS_DATABASE_URL` selects `sqlite:`, `postgres://` or `mysql://`. | Zero-setup start, and storage independent of one database ([ADR 0009](adr/0009-storage-drivers.md)). |
| v0.1.0-rc.1 | Concurrent writes that lose repeatedly return `409 conflict`. | Optimistic concurrency replaced row locks ([ADR 0009](adr/0009-storage-drivers.md)). |
| v0.1.0-rc.1 | The idempotency request fingerprint includes `Content-Type`. | A call rejected for its `Content-Type` and retried with a corrected one is a different request, not a replay of the stored 415. |
| v0.1.0-rc.1 | Seals use `/SubFilter /ETSI.CAdES.detached`, with no `signing-time` attribute. Production seal keys are ECDSA P-256. | Strict PAdES baseline ([ADR 0007](adr/0007-strict-pades.md), [ADR 0008](adr/0008-one-kms-key.md)). Packages built earlier still verify. |

No endpoint, request or response field, or event type was removed or renamed in these changes. The table lists the behaviour that did change.
