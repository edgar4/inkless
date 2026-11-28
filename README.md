# Inkless

[![Go Reference](https://pkg.go.dev/badge/github.com/edgar4/inkless.svg)](https://pkg.go.dev/github.com/edgar4/inkless)

Inkless is a self-hosted document-signing service and an offline verification library, written in Go.

An application uploads a PDF, names the signers and sends each one into a hosted signing ceremony. In the ceremony the signer reviews the document, consents, confirms an emailed code, and signs or declines. Inkless then seals the final PDF (PAdES, with an RFC 3161 timestamp) and builds an evidence package. Anyone holding the published trust data can verify that package without contacting the service.

Inkless knows nothing about the applications that use it. They pass an opaque `external_ref` and `metadata`, and receive signed webhooks.

## What it guarantees, and what it does not

If every verification check passes with correctly configured trust anchors:

- `final.pdf` and `evidence.json` are byte-for-byte what Inkless sealed and signed.
- `final.pdf` begins with exactly the bytes the signers were shown.
- The evidence existed no later than the timestamp authority's time, and was signed by a key that was listed and not compromised at that time.
- For each signer, the evidence records consent, a passed email-code challenge and a sign event bound to the document digest.

It does **not** show who was at the keyboard: only that someone with the application's session and access to the signer's inbox acted. The assurance level is an email-verified simple electronic signature. Inkless makes no claim about legal effect in any jurisdiction. Details: [threat model](docs/threat-model.md).

## How it works

```mermaid
flowchart LR
  App[Your application] -->|API v1, Idempotency-Key| API
  Webhooks -->|signed events| App
  Signer((Signer's browser)) -->|session link, email code, consent| Ceremony
  subgraph Inkless
    API --> Service
    Ceremony --> Service
    Service --> Store[(Storage: SQLite, PostgreSQL, MySQL)]
    Service --> Webhooks
    Service --> Seal[PAdES seal and evidence JWS]
  end
  Seal -->|crypto.Signer| KMS[AWS KMS]
  Seal -->|RFC 3161| TSA[Timestamp authority]
  Service -->|SMTP| Inbox[Signer's inbox]
  Seal --> Artifacts[final.pdf and evidence.zip]
  Verifier[inkless verify or verify package] -.->|offline| Artifacts
```

1. The application uploads a PDF, creates a signing request and issues it. An issued request cannot change.
2. For each signer, the application creates a single-use session link with an assertion about its logged-in user and redirects the browser there.
3. Inkless emails a 6-digit code to the signer's address, shows the stored PDF, records consent, and records the signature or the decline. Every step is a hash-chained event.
4. When everyone has signed, Inkless appends a summary page and seals the PDF as one incremental update. The original bytes are left untouched. It signs the canonical evidence (JWS), timestamps it, and builds `evidence.zip`.
5. Events are delivered as signed webhooks, at least once and in order per request.

See [integration](docs/integration.md), [evidence format](docs/evidence-format.md) and [verification](docs/verification.md).

## Install and quickstart

Requires Go 1.26 or Docker.

```bash
docker compose up
```

or

```bash
go install github.com/edgar4/inkless/cmd/inkless@latest
inkless serve
```

With no settings, `serve` listens on `:8080` and stores everything in `./inkless.db` (SQLite). It runs in **development mode**: synthetic keys, a built-in test TSA, and signing codes written to the log instead of emailed. Do not use development mode for real documents.

Create an application. Its API key and webhook secret are printed once:

```bash
inkless apps create -name "My App (dev)" -origin http://localhost:3000 -webhook-url http://localhost:3000/hooks/inkless
```

With Docker, prefix commands with `docker compose exec inkless /inkless`.

Verify an evidence package or a sealed PDF offline, here the committed synthetic fixture:

```bash
inkless verify \
  -root "$(cat testdata/fixture/root.txt)" \
  -seal-ca testdata/fixture/seal-ca.pem \
  -tsa-ca testdata/fixture/tsa-ca.pem \
  testdata/fixture/evidence.zip
```

For a running service, `inkless keys trust -out trust/` exports the trust data (`root.txt`, `keys.json`, `seal-ca.pem`, `tsa-ca.pem`).

## Configuration

Environment variables only; there is no config file. Limits and timeouts are built in.

| Variable | Default | Production |
|---|---|---|
| `INKLESS_DATABASE_URL` | `sqlite:inkless.db` | `postgres://...` or `mysql://...` for more than one instance |
| `INKLESS_ADDR` | `:8080` | |
| `INKLESS_PUBLIC_URL` | `http://localhost:<port>` | required, `https://` |
| `INKLESS_KMS_KEY` | unset: development keys | required: AWS KMS key id or ARN (`ECC_NIST_P256`) |
| `INKLESS_SMTP_URL` | unset: log mailer | required: `smtp://user:pass@host:587?from=address` or `smtps://` |
| `INKLESS_TSA_URL` | built-in test TSA | required: RFC 3161 TSA URL |
| `INKLESS_TRUST_PROXY` | `false` | `true` behind a reverse proxy that sets `X-Forwarded-For` |

AWS credentials and region come from the standard AWS SDK sources (`AWS_REGION`, profile, or instance role). Development mode applies only when `INKLESS_KMS_KEY` is unset and the public URL host is local (`localhost`, `127.0.0.1`, `::1`, `*.localhost`, `*.test`). Any other public URL requires the production settings, or `serve` refuses to start.

Applications, API keys, webhook URLs and secrets, and published key material live in the database. Manage them with `inkless apps` and `inkless keys`. Run `inkless` with no arguments for usage. Details: [operations](docs/operations.md) and [key management](docs/key-management.md).

## Storage

SQLite is the default and needs no setup. PostgreSQL and MySQL are selected by URL scheme:

```
sqlite:/var/lib/inkless/inkless.db
postgres://user:pass@host:5432/inkless?sslmode=verify-full
mysql://user:pass@host:3306/inkless?tls=true
```

Each driver migrates its own schema on start. SQLite is single-instance: run one `inkless serve` per database file. The service uses optimistic concurrency, so it needs no row locks, and any driver that passes `storage/storagetest` works. See [operations](docs/operations.md#storage) and [ADR 0009](docs/adr/0009-storage-drivers.md).

## Integrating an application

Use the [Go client](https://pkg.go.dev/github.com/edgar4/inkless/client) or any HTTP client against [api/openapi.yaml](api/openapi.yaml). [docs/integration.md](docs/integration.md) covers the flow, idempotency, webhooks and their verification, reconciliation, and the Go client. [examples/e2e](examples/e2e/main.go) runs a complete synthetic flow.

## Documentation

| Document | Contents |
|---|---|
| [integration.md](docs/integration.md) | API flow, idempotency, webhooks, reconciliation, Go client, contract changes |
| [evidence-format.md](docs/evidence-format.md) | `evidence.zip` layout, canonical JSON, JWS, key list |
| [verification.md](docs/verification.md) | `inkless verify`, trust inputs, each check and its result |
| [key-management.md](docs/key-management.md) | Root key, KMS key, seal certificate, rotation, compromise |
| [threat-model.md](docs/threat-model.md) | Assets, actors, threats, guarantees, residual risks |
| [operations.md](docs/operations.md) | Configuration, deployment, storage, limits, retention |
| [adr/](docs/adr) | Architecture decisions |

## Project status

`v0.1.0-rc.1`: feature-complete for the first release; not yet reviewed or run in production.

- The PAdES seal is built to the baseline B-T profile. It is checked by the tests, qpdf and pdfsig, but not yet by the EU DSS validator ([ADR 0007](docs/adr/0007-strict-pades.md)).
- AWS KMS is the only production key backend.
- No built-in deletion or retention jobs ([operations](docs/operations.md#retention)).

Breaking changes are possible before v1. They are recorded in [integration.md](docs/integration.md#contract-changes).

## Development

```bash
go test ./...
```

SQLite tests always run. To run the storage and acceptance tests against PostgreSQL and MySQL too:

```bash
docker compose --profile test up -d postgres mysql
INKLESS_TEST_POSTGRES_URL='postgres://postgres@127.0.0.1:15432/postgres?sslmode=disable' \
INKLESS_TEST_MYSQL_URL='mysql://root@127.0.0.1:13306/' go test ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md). The repository holds synthetic data only.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
