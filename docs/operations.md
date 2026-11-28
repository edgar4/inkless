# Operations

## Configuration

`inkless serve` reads environment variables only. There is no config file.

| Variable | Default | Production |
|---|---|---|
| `INKLESS_DATABASE_URL` | `sqlite:inkless.db` | `postgres://...` or `mysql://...` for more than one instance |
| `INKLESS_ADDR` | `:8080` | |
| `INKLESS_PUBLIC_URL` | `http://localhost:<port>` | required, `https://` |
| `INKLESS_KMS_KEY` | unset: development keys | required: AWS KMS key id or ARN (`ECC_NIST_P256`) |
| `INKLESS_SMTP_URL` | unset: log mailer | required: `smtp://user:pass@host:587?from=address` or `smtps://` |
| `INKLESS_TSA_URL` | built-in test TSA | required: RFC 3161 TSA URL |
| `INKLESS_TRUST_PROXY` | `false` | `true` behind a reverse proxy that sets `X-Forwarded-For` |

- **Development mode** applies when `INKLESS_KMS_KEY` is unset and the public URL host is `localhost`, `127.0.0.1`, `::1`, `*.localhost` or `*.test`. It uses synthetic keys generated on first start and stored in the database, a test TSA served at `/dev/tsa`, and a mailer that writes codes to the log. Any other public URL is production: `serve` refuses to start without the three production variables and an https URL.
- **AWS**: credentials and region come from the AWS SDK default chain (`AWS_REGION`, `AWS_PROFILE`, environment keys, or an instance or task role). The service needs `kms:Sign` and `kms:GetPublicKey` on its key.
- **SMTP**: `smtp://` upgrades with STARTTLS when the server offers it, otherwise it sends in plain text; `smtps://` uses implicit TLS (default port 465; 587 for `smtp://`). Without `from=`, mail comes from `inkless@<public host>`.
- **Secret**: the secret that hashes signing codes is generated on first start and stored in the database.
- **CLI**: `inkless apps ...` and `inkless keys publish|trust` read `INKLESS_DATABASE_URL` and act on the same database.

Applications are managed with `inkless apps create|list|update|rotate-key|rotate-secret`. Keys are managed with `inkless keys` ([key-management.md](key-management.md)).

## Built-in limits

| Limit | Value |
|---|---|
| PDF upload | 20 MiB, 200 pages |
| Signers per request | 10 |
| `POST /v1/verify` body | 128 MiB |
| Session link | single use, 10 minutes |
| Ceremony after opening the link | 30 minutes, bound to the browser by cookie |
| Email code | 6 digits, 10 minutes, 5 attempts, 3 sends per session |
| Idempotency keys | kept 24 hours |
| Webhook retries | backoff from 10 seconds doubling up to 6 hours, for 72 hours |
| Webhook and TSA HTTP timeout | 15 seconds |
| Background jobs (expiry, sealing, webhooks) | every 2 seconds |

## Deployment

1. Pick the storage. SQLite for a single instance, PostgreSQL or MySQL for several.
2. Set up keys ([key-management.md](key-management.md)): offline root key, KMS key, key list, seal certificate, and `inkless keys publish`.
3. Create applications with `inkless apps create`.
4. Run `inkless serve` with the production variables behind a TLS-terminating proxy. Set `INKLESS_TRUST_PROXY=true` only if the proxy overwrites `X-Forwarded-For`.
5. Publish the verifier trust data (`inkless keys trust -out DIR`) through a channel other than the service itself.

The container image (`Dockerfile`) is distroless, runs as non-root, and uses `/data` as its working directory and volume, so the default SQLite file is `/data/inkless.db`. `GET /healthz` returns 200 when the process is serving. `serve` logs JSON to stderr and shuts down gracefully on SIGTERM.

Encryption at rest is the job of the database and disk. Inkless stores API keys and codes hashed, but documents, artifacts, personal data and webhook secrets are stored as they are.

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
