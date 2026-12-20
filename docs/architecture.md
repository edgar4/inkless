# Architecture

## How the parts fit together

Your app starts a signing request. Inkless guides each signer through the document, saves their decisions and tells your app when the files are ready.

```mermaid
flowchart TD
  App[Your application] -->|API, webhooks| Inkless
  Signer((Signer)) -->|link, verification, consent| Inkless
  Inkless --> DB[(Database)]
  Inkless -->|sign| KMS[Key provider]
  Inkless -->|timestamp| TSA[TSA]
  Inkless --> Out[final.pdf + evidence.zip]
  Out -.->|offline| Verify[inkless verify]
```

Inkless stores signing records in SQLite, PostgreSQL or MySQL. It signs the files using OpenBao, Vault, AWS KMS or a local key file. A timestamp authority (TSA) confirms when the evidence existed. You can [check the finished files offline](verification.md) without contacting either service.

## Packages

Public packages are the supported API. Everything under `internal/` can change in any release.

| Package | Role |
|---|---|
| `client` | Go client for API v1, API types, webhook signing and verification. |
| `evidence` | Evidence package format: types, canonical JSON, hash chain, key list parsing, safe zip reading. |
| `verify` | Offline verification of an evidence package or sealed PDF. |
| `blob` | Blob store interface (content-addressed `Put` and `Get`) and the driver registry. |
| `blob/disk`, `blob/s3` | Drivers for a local directory and for S3-compatible stores. |
| `blob/blobtest` | Conformance suite every blob driver must pass. |
| `storage` | Storage interface, record types and the driver registry. |
| `storage/sqlstore` | Shared `database/sql` implementation used by the built-in drivers. |
| `storage/sqlite`, `storage/postgres`, `storage/mysql` | Drivers, each with embedded migrations. |
| `storage/storagetest` | Conformance suite every driver must pass. |
| `internal/service` | Requests, ceremony state machine, events, webhooks, sealing and background jobs. |
| `internal/httpapi` | API v1 handlers, authentication, idempotency. |
| `internal/ceremony` | Hosted signing pages. |
| `internal/server` | Assembles the HTTP handler. |
| `internal/pack` | Builds evidence packages and signed key lists. |
| `internal/seal` | PAdES seal and summary page, as one incremental update. |
| `internal/pdf` | Upload checks and merging. |
| `internal/signer`, `internal/signer/awskms`, `internal/signer/transit` | Signing keys (key providers by URL scheme, or development), published key material, key list editing. |
| `internal/tsa` | RFC 3161 client. |
| `internal/mail` | SMTP and development log mailers. |
| `internal/devpki` | Synthetic keys, certificates and a test TSA for development and tests. |
| `internal/fixture`, `internal/testenv` | Synthetic fixtures and an in-process service for tests. |
| `cmd/inkless` | `serve`, `verify`, `merge`, `apps`, `keys`, `api`, `blobs`, `healthcheck`, `version`. |
| `examples/client`, `examples/e2e` | An integration using only `client`; an in-process end-to-end run. |

## Dependency rules

- `blob`, `client`, `evidence` and `storage` import nothing from this module. `verify` imports only `evidence`. Integrators who only verify packages depend on `verify` and `evidence` alone.
- Blob drivers import only `blob`. Storage drivers import only `storage` and `storage/sqlstore`. The service talks to storage only through the `storage` interfaces, so no SQL or driver type crosses that boundary.
- Dependencies point from the HTTP layer (`server`, `httpapi`, `ceremony`) to `service`, and from `service` to storage, crypto and mail. Nothing points back.
- Production packages never import test support (`internal/fixture`, `internal/testenv`, `storage/storagetest`, `blob/blobtest`).

`internal/arch` enforces these rules with an explicit allow-list of imports per package. A new package or dependency fails that test until the list is updated, which makes every change to the graph a reviewed decision.

## Request lifecycle

1. **Draft and issue.** `POST /v1/documents` stores the checked PDF. `POST /v1/signing-requests` creates a draft, and `issue` freezes it. Every state change appends an event to the request's hash chain and queues a webhook delivery, in the same transaction.
2. **Session.** The application asserts who its user is. Inkless creates a single-use link bound to one signer.
3. **Ceremony.** Opening the link binds the ceremony to that browser by cookie. The signer requests an emailed code, enters it, reviews the stored PDF, consents, and signs or declines. Every step rechecks request state, expiry, signing order and document digest in one transaction.
4. **Completion.** When the last signer signs, the request is `completed`. A background job seals the PDF and builds the evidence package outside any transaction, then stores the artifacts. `request.completed` is delivered only after the artifacts exist.
5. **Delivery.** Webhook jobs send each request's events in sequence order, with up to 8 deliveries at once, and retry with backoff.

Expiry, sealing and webhook delivery run as independent loops, so a slow receiver or a failing seal cannot delay the others. A request that fails to seal backs off and does not block later ones.

## Concurrency

The service holds no locks in the database or in memory across requests. It relies on these mechanisms:

- **Optimistic writes.** Requests, sessions and challenges carry a version. Updates are conditional on the version, and a lost race returns `storage.ErrConflict`. The service reruns the whole transaction, up to 10 times, before answering 409.
- **Unique constraints.** Event sequence numbers, ids and idempotency keys are unique, so duplicates fail instead of overwriting.
- **Leases.** Webhook workers claim a delivery by conditionally moving its next attempt time 2 minutes ahead, and the sealing job claims a request with a 2-minute seal lease. Any number of instances can run jobs. A crashed worker's lease simply expires.
- **Idempotent sealing.** Artifacts are inserted only if none exist. An in-process guard avoids sealing the same request twice on one instance. Across instances, the duplicate result is discarded.

SQLite allows one writer at a time, so a SQLite deployment is one instance.

## Errors and logging

- Service errors carry an HTTP status and a stable code (`client.Error` on the wire).
- Any other error becomes `500 internal` with no detail in the response, and is logged with the route and request id (`X-Request-Id`, echoed on every response).
- Logs are structured JSON (`log/slog`). They contain ids and outcomes, never personal data, codes, secrets or document content.

## Further reading

- [Architecture decisions](https://github.com/edgar4/inkless/tree/main/docs/adr) record the decisions behind the format, keys, PAdES profile, storage and configuration.
- [threat-model.md](threat-model.md) records what the design defends against.
