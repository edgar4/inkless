---
title: "Architecture"
description: "How Inkless handles a signing request: how the parts fit together, the Go packages, their dependency rules, concurrent updates, errors and logging."
---

# How Inkless works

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

<a id="request-lifecycle"></a>

## Follow a signing request

1. **Upload and issue.** `POST /v1/documents` checks and saves the PDF. `POST /v1/signing-requests` creates a draft. Calling `issue` fixes the document, signers and order. Inkless records each change and queues its webhook in one database transaction.
2. **Open a session.** The app tells Inkless who logged in. Inkless gives that signer a single-use link. If the request uses `invite_by_email`, a background job instead emails each signer a link when their turn comes, and opening it starts a session. A cookie keeps the session in the browser that opened it.
3. **Review and decide.** By default, the signer enters an email code and opens the full PDF. An app can also [confirm a login and review](integration.md#reuse-a-verified-login-and-review). The signer can decline or agree and sign. Inkless checks the request, deadline, signing order and document digest before saving the decision.
4. **Prepare the files.** The last signature sets the request to `completed` and wakes a background job, which seals the PDF and builds the ZIP outside the transaction. Inkless waits for both files before sending `request.completed`.
5. **Notify the app.** Workers deliver events in order for each request. Up to eight deliveries can run at once. A slow receiver won't delay sealing or expiry. A failed sealing job waits before retrying so later jobs can continue.

## Packages

If you’re adding Inkless to an app, start with `client`. To check a package offline, start with `verify`. Public packages are supported. Anything under `internal/` can change in any release.

| Package | Role |
|---|---|
| `client` | Go client for API v1, API types, webhook signing and verification. |
| `evidence` | Evidence package format: types, canonical JSON, hash chain, key list parsing, safe zip reading. |
| `verify` | Offline verification of an evidence package or sealed PDF. |
| `blob` | Blob store interface (content-addressed `Put` and `Get`) and the driver registry. |
| `blob/disk`, `blob/s3` | Drivers for a local directory and for S3-compatible stores. |
| `blob/blobtest` | Conformance suite every blob driver must pass. |
| `storage` | Storage interface, record types and the driver registry. |
| `storage/sqlstore` | Shared `database/sql` implementation used by the built-in drivers, and the schema SQLite and PostgreSQL share. |
| `storage/sqlite`, `storage/postgres`, `storage/mysql` | Drivers. MySQL embeds its own schema. |
| `storage/storagetest` | Shared tests every driver must pass. |
| `internal/service` | Requests, signing steps, events, webhooks, invitation emails, sealing and background jobs. |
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
| `cmd/inkless` | `dev`, `serve`, `verify`, `merge`, `apps`, `keys`, `api`, `blobs`, `doctor`, `healthcheck`, `version`. |
| `examples/client`, `examples/curl`, `examples/receiver`, `examples/e2e` | An integration using only `client`; the same with curl; a durable webhook receiver; an in-process end-to-end run. |
| `clients/typescript` | TypeScript client with types generated from `api/openapi.yaml`, tested against `inkless dev`. |
| `deploy` | Docker Compose templates, backup and restore scripts, and the recovery drill CI runs. |

## Dependency rules

- `blob`, `client`, `evidence` and `storage` import nothing from this module. `verify` imports only `evidence`. Integrators who only verify packages depend on `verify` and `evidence` alone.
- Blob drivers import only `blob`. Storage drivers import only `storage` and `storage/sqlstore`. The service talks to storage only through the `storage` interfaces, so no SQL or driver type crosses that boundary.
- Dependencies point from the HTTP layer (`server`, `httpapi`, `ceremony`) to `service`, and from `service` to storage, crypto and mail. Nothing points back.
- Production packages never import test support (`internal/fixture`, `internal/testenv`, `storage/storagetest`, `blob/blobtest`).

`internal/arch` enforces these rules with an explicit allow-list of imports per package. When you add a package or import, update that list so reviewers can see which dependencies changed.

<a id="concurrency"></a>

## When two updates arrive together

Suppose a signer opens two tabs while the sender revokes the request. Inkless needs to decide which change gets saved, even when the requests reach different servers.

- **Check the version.** Each request, session and challenge has a version. If it changed after Inkless read it, storage returns `storage.ErrConflict`. Inkless retries the whole transaction up to 10 times before returning HTTP 409.
- **Reject duplicates.** The database requires unique IDs, event sequence numbers within a request and idempotency keys within an app.
- **Reserve work.** A worker claims a webhook delivery by moving the next attempt two minutes ahead. Sealing jobs also get two minutes. If a worker crashes, another can take over when the reservation expires.
- **Save one result.** A server avoids running the same sealing job twice at once. If two servers finish the same job, the database accepts only the first result.

SQLite allows one writer at a time. Run one server per SQLite file.

## Errors and logging

Handle known errors by HTTP status and stable code (`client.Error`). Unexpected errors return `500 internal`. Look for the response's `X-Request-Id` in the JSON logs (`log/slog`) to find the route and outcome.

Production logs leave out personal details, secrets, email codes and document contents. In development the default mailer logs codes and invitation links with masked addresses.

## Further reading

- [Design decisions](https://github.com/edgar4/inkless/tree/main/docs/adr) explain why Inkless works this way.
- [What you can trust](threat-model.md) explains what verification can establish.
