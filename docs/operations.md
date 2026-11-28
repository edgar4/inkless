# Operations

For operators running Inkless. This page covers configuration, built-in limits, deployment, storage drivers and data retention.

## Configuration

`inkless serve` reads environment variables only. There is no config file.

| Variable | Default | Production |
|---|---|---|
| `INKLESS_DATABASE_URL` | `sqlite:inkless.db` | `postgres://...` or `mysql://...` for more than one instance |
| `INKLESS_ADDR` | `127.0.0.1:8080` in development mode, else `:8080` | |
| `INKLESS_PUBLIC_URL` | `http://<listen host>:<port>` (`localhost` for an unspecified host) | required, `https://` |
| `INKLESS_KMS_KEY` | unset: development keys | required: AWS KMS key id or ARN (`ECC_NIST_P256`) |
| `INKLESS_SMTP_URL` | unset: log mailer | required: `smtp://user:pass@host:587?from=address` (STARTTLS) or `smtps://` |
| `INKLESS_TSA_URL` | built-in test TSA | required: `https://` RFC 3161 TSA URL |
| `INKLESS_TRUST_PROXY` | `false` | `true` behind a reverse proxy that appends to `X-Forwarded-For` (any `strconv.ParseBool` value; anything else is an error) |

- **Development mode** applies when `INKLESS_KMS_KEY` is unset and the public URL host is `localhost`, `127.0.0.1`, `::1`, `*.localhost` or `*.test`. It uses synthetic keys generated on first start and stored in the database, a test TSA served at `/dev/tsa`, and a mailer that logs each code with a masked recipient. Webhooks may target loopback addresses. Any other public URL is production: `serve` refuses to start without the three production variables and an https URL.
- **AWS**: credentials and region come from the AWS SDK default chain (`AWS_REGION`, `AWS_PROFILE`, environment keys, or an instance or task role). The service needs `kms:Sign` and `kms:GetPublicKey` on its key.
- **SMTP**: `smtp://` requires STARTTLS and `smtps://` uses implicit TLS (default ports 587 and 465), at TLS 1.2 or later. Plain text is allowed only to a loopback relay such as a local mail catcher, and credentials are never sent without TLS. Without `from=`, mail comes from `inkless@<public host>`.
- **Secret**: the secret that hashes signing codes is generated on first start and stored in the database.
- **CLI**: `inkless apps ...` and `inkless keys publish|trust` read `INKLESS_DATABASE_URL` and act on the same database.

Applications are managed with `inkless apps create|list|update|rotate-key|rotate-secret`. Keys are managed with `inkless keys` ([key-management.md](key-management.md)).

## Built-in limits

| Limit | Value |
|---|---|
| PDF upload | 20 MiB, 200 pages |
| Signers per request | 10 |
| `POST /v1/verify` | 64 MiB body, PDF limits on the PDF part, 30 seconds |
| Session link | single use, 10 minutes |
| Ceremony after opening the link | 30 minutes, bound to the browser by cookie |
| Email code | 6 digits, 10 minutes, 5 attempts and 3 sends per session |
| Per signer and request, across sessions | 10 sessions, 10 code sends, 10 failed codes; the last locks the signer |
| Idempotency keys | kept 24 hours |
| Webhook retries | backoff from 10 seconds doubling up to 6 hours, for 72 hours; 8 concurrent deliveries |
| Webhook destinations (production) | loopback, link-local (including cloud metadata), unspecified and multicast addresses refused at connect time |
| HTTP server | 10 s to read headers, 64 KiB of headers, 2 min read, write and idle |
| Sealing retries | failing requests back off from 5 seconds doubling to 10 minutes; at most 10 sealed per tick |
| Webhook HTTP timeout | 15 seconds |
| TSA | 30 seconds, 1 MiB response |
| Background jobs | expiry, sealing and webhooks run independently, every 2 seconds |

## Deployment

1. Pick the storage. SQLite for a single instance, PostgreSQL or MySQL for several.
2. Set up keys ([key-management.md](key-management.md)): offline root key, KMS key, key list, seal certificate, and `inkless keys publish`.
3. Create applications with `inkless apps create`.
4. Run `inkless serve` with the production variables behind a TLS-terminating proxy. Set `INKLESS_TRUST_PROXY=true` only if the proxy overwrites `X-Forwarded-For`.
5. Publish the verifier trust data (`inkless keys trust -out DIR`) through a channel other than the service itself.

`GET /healthz` returns 200 when the process is serving. `serve` logs JSON to stderr, with a request id per HTTP request, and drains in-flight requests and background jobs on SIGTERM.

Encryption at rest is the job of the database and disk. Inkless stores API keys and codes hashed, but documents, artifacts, personal data and webhook secrets are stored as they are.

## Docker

Release images are published to `ghcr.io/edgar4/inkless:<version>` for linux/amd64 and linux/arm64. They are built by the release workflow with an SBOM and a provenance attestation, and signed keyless with cosign. To check an image before running it:

```bash
cosign verify ghcr.io/edgar4/inkless:<version> \
  --certificate-identity-regexp '^https://github.com/edgar4/inkless/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image:

- **Build:** a static binary (`CGO_ENABLED=0`, `-trimpath`) on distroless `static-debian12:nonroot`. Base images are pinned by digest.
- **Runtime:** runs as UID 65532 with no shell. Its working directory and only volume is `/data`, so the default SQLite file is `/data/inkless.db`. It sets `INKLESS_ADDR=:8080`, and `HEALTHCHECK` runs `inkless healthcheck`.
- **Secrets:** none are baked in. Pass configuration as environment variables.
- **Read-only root:** the root filesystem can be mounted read-only. Mount `/data` and a tmpfs at `/tmp`, which Go uses for large multipart uploads to `POST /v1/verify`.

```bash
docker run -d --read-only --tmpfs /tmp -v inkless-data:/data -p 8080:8080 \
  -e INKLESS_PUBLIC_URL=https://sign.example.test -e INKLESS_KMS_KEY=... -e INKLESS_SMTP_URL=... -e INKLESS_TSA_URL=... \
  ghcr.io/edgar4/inkless:<version>
```

`docker-compose.yml` runs the development stack with no configuration: SQLite in a volume, read-only root, all capabilities dropped, published on 127.0.0.1 only. Optional profiles:

| Profile | Adds | Use with |
|---|---|---|
| `mail` | Mailpit at http://localhost:8025 | `INKLESS_SMTP_URL=smtp://mailpit:1025` |
| `postgres` | PostgreSQL 17 | `INKLESS_DATABASE_URL='postgres://postgres@postgres:5432/postgres?sslmode=disable'` |
| `mysql` | MySQL 8.4 | `INKLESS_DATABASE_URL='mysql://root@mysql:3306/inkless'` |
| `test` | PostgreSQL and MySQL on 127.0.0.1 for `make test-db` | |

For example: `INKLESS_SMTP_URL=smtp://mailpit:1025 docker compose --profile mail up`. `make docker-build`, `make docker-run` and `make docker-scan` (Trivy, failing on high or critical findings) wrap the image commands.

## Storage

| Scheme | Driver | Notes |
|---|---|---|
| `sqlite:PATH` | modernc.org/sqlite (pure Go, no cgo) | Default. WAL mode, one writer at a time. **Single instance only.** |
| `postgres://`, `postgresql://` | pgx | Any number of instances. |
| `mysql://user:pass@host:port/db?params` | go-sql-driver/mysql | Any number of instances. MySQL 8 or later. Default isolation READ COMMITTED. |

- Each driver embeds its migrations and applies them on open, under a database-level lock (PostgreSQL advisory lock, MySQL `GET_LOCK`). The migration table is `inkless_migrations`.
- The service never takes row locks. Concurrent changes are detected by version columns and conditional updates, retried, and surfaced as `409 conflict` if they keep losing. Workers claim webhook deliveries with a conditional update and a 2-minute lease, so several instances can run jobs at once.
- Back up the database: it holds documents, evidence, artifacts, application credentials, the code secret and published key material. Development keys also live there.

### Writing a driver

Implement `storage.Store` and register it from `init` with `storage.Register("scheme", open)`. A driver for a `database/sql` database can reuse `storage/sqlstore` and supply a `Dialect` and migrations, as the three built-in drivers do. Run `storagetest.Run` from the driver's tests. Every driver must pass that suite, including its concurrency cases.

## Retention

Inkless deletes nothing except idempotency records after 24 hours. Documents, requests, events, artifacts and personal data (signer names, emails, IP addresses, user agents) are kept until you delete them. Version 0.1 has no deletion API. Set your retention policy before production and apply it at the database level. Keep the evidence and final PDF for as long as you may need to prove a signature, and delete personal data when your policy requires it.
