# Operations

For operators running Inkless. This page covers configuration, built-in limits, deployment, storage drivers, document storage and data retention.

## Configuration

`inkless serve` reads environment variables only. There is no config file.

| Variable | Default | Production |
|---|---|---|
| `INKLESS_DATABASE_URL` | `sqlite:inkless.db` | `postgres://...` or `mysql://...` for more than one instance |
| `INKLESS_BLOB_URL` | `file:blobs` (`/data/blobs` in the Docker image) | `s3://bucket[/prefix]?region=...` for more than one instance; `file:` is for a single instance |
| `INKLESS_ADDR` | `127.0.0.1:8080` in development mode, else `:8080` | |
| `INKLESS_DEV` | `false` | `true` lets development mode listen on a non-loopback `INKLESS_ADDR`, as in a container; otherwise that is an error |
| `INKLESS_WEBHOOK_PRIVATE` | `false` | `true` lets production webhooks reach private (10/8, 172.16/12, 192.168/16, fc00::/7) and shared (100.64/10) addresses, for receivers on an internal network |
| `INKLESS_PUBLIC_URL` | `http://<listen host>:<port>` (`localhost` for an unspecified host) | required, `https://` |
| `INKLESS_SIGNING_KEY` | unset: development keys | required: a P-256 key URL, `transit://host:8200/transit/seal`, `awskms:alias/inkless` or `file:/run/secrets/seal.key` ([key-management.md](key-management.md#key-providers)) |
| `INKLESS_SMTP_URL` | unset: log mailer | required: `smtp://user:pass@host:587?from=address` (STARTTLS) or `smtps://` |
| `INKLESS_TSA_URL` | built-in test TSA | required: `https://` RFC 3161 TSA URL |
| `INKLESS_TRUST_PROXY` | `false` | `true` behind a reverse proxy that appends to `X-Forwarded-For` (any `strconv.ParseBool` value; anything else is an error) |

- **Development mode** applies when `INKLESS_SIGNING_KEY` is unset and the public URL host is `localhost`, `127.0.0.1`, `::1`, `*.localhost` or `*.test`. It uses synthetic keys generated on first start and stored in the database, a test TSA served at `/dev/tsa`, and, unless `INKLESS_SMTP_URL` is set, a mailer that logs each code with a masked recipient. Webhooks may target loopback addresses. It listens only on loopback unless `INKLESS_DEV=true`, and refuses a database that holds published production keys. Any other public URL is production: `serve` refuses to start without the three production variables and an https URL.
- **AWS**: credentials and region come from the AWS SDK default chain (`AWS_REGION`, `AWS_PROFILE`, environment keys, or an instance or task role), for `awskms:` keys and `s3://` blobs.
- **SMTP**: `smtp://` requires STARTTLS and `smtps://` uses implicit TLS (default ports 587 and 465), at TLS 1.2 or later. Plain text is allowed only to a loopback relay, or to any relay in development mode (for example Mailpit in docker compose). Credentials are never sent without TLS. Without `from=`, mail comes from `inkless@<public host>`.
- **Secret**: the secret that hashes signing codes is generated on first start and stored in the database.
- **CLI**: `inkless apps ...` and `inkless keys publish|trust` read `INKLESS_DATABASE_URL` and act on the same database. They do not touch documents, so they need no `INKLESS_BLOB_URL`. `inkless api ...` instead calls a running server at `INKLESS_API_URL` (default `http://127.0.0.1:8080`) with an application's `INKLESS_API_KEY` ([integration.md](integration.md#cli)).

Applications are managed with `inkless apps create|list|update|rotate-key|rotate-secret`. Keys are managed with `inkless keys` ([key-management.md](key-management.md)).

## Built-in limits

| Limit | Value |
|---|---|
| PDF upload | 20 MiB, 200 pages (for merged uploads: the whole body and the merged result; at most 2 merges at once, 30 seconds each) |
| Signers per request | 10 |
| `POST /v1/verify` | 64 MiB body, PDF limits on the PDF part, 30 seconds; at most half the CPUs (at least 1) verifying at once, counting verifications that outlived their timeout, else `429 verify_busy` |
| Session link | single use, 10 minutes |
| Ceremony after opening the link | 30 minutes, bound to the browser by cookie |
| Email code | 6 digits, 10 minutes, 5 attempts and 3 sends per session |
| Per signer and request, across sessions | 10 opened session links, 10 code sends, 10 failed codes; the last locks the signer. All three reset 24 hours after the signer's last counted activity |
| Idempotency keys | kept 24 hours; a key still in progress after 5 minutes (for example after a crash) is taken over by the next retry |
| Webhook retries | backoff from 10 seconds doubling up to 6 hours, for 72 hours; 8 concurrent deliveries |
| Webhook destinations (production) | loopback, link-local and AWS IPv6 metadata (`fd00:ec2::254`), unspecified and multicast addresses refused at connect time; private and shared addresses too unless `INKLESS_WEBHOOK_PRIVATE=true` |
| HTTP server | 10 s to read headers, 64 KiB of headers, 2 min read, write and idle |
| Sealing retries | failing requests back off from 5 seconds doubling to 10 minutes; at most 10 sealed per tick |
| Webhook HTTP timeout | 15 seconds |
| TSA | 30 seconds, 1 MiB response |
| Background jobs | expiry, sealing and webhooks run independently, every 2 seconds |

## Deployment

[production.md](production.md) walks through these steps with commands, including where to get each prerequisite.

1. Pick the storage. SQLite for a single instance, PostgreSQL or MySQL for several.
2. Set up keys ([key-management.md](key-management.md)): offline root key, signing key, key list, seal certificate, and `inkless keys publish`.
3. Create applications with `inkless apps create`.
4. Run `inkless serve` with the production variables behind a TLS-terminating proxy. Set `INKLESS_TRUST_PROXY=true` only if the proxy appends the client address to `X-Forwarded-For` or replaces the header with it, and clients cannot reach `serve` directly.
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
  -e INKLESS_PUBLIC_URL=https://sign.example.test -e INKLESS_SIGNING_KEY=... -e INKLESS_SMTP_URL=... -e INKLESS_TSA_URL=... \
  ghcr.io/edgar4/inkless:<version>
```

`docker-compose.yml` runs the development stack with no configuration: SQLite and blobs in a volume, read-only root, all capabilities dropped, published on 127.0.0.1 only. Mail goes to Mailpit, whose inbox is at http://localhost:8025 (SMTP on 127.0.0.1:1025; set `MAILPIT_PORT` and `MAILPIT_SMTP_PORT` to move them). Optional profiles:

| Profile | Adds | Use with |
|---|---|---|
| `postgres` | PostgreSQL 17 | `INKLESS_DATABASE_URL='postgres://postgres@postgres:5432/postgres?sslmode=disable'` |
| `mysql` | MySQL 8.4 | `INKLESS_DATABASE_URL='mysql://root@mysql:3306/inkless'` |
| `s3` | MinIO on 127.0.0.1:19000 with the bucket `inkless-test` | `INKLESS_BLOB_URL='s3://inkless-test?region=us-east-1&endpoint=http://minio:9000&path_style=true'`, `AWS_ACCESS_KEY_ID=inkless-dev`, `AWS_SECRET_ACCESS_KEY=inkless-dev-secret` |
| `test` | PostgreSQL, MySQL, MinIO, OpenBao (127.0.0.1:18200, Transit key `inkless-test`, token `inkless-dev-token`) and Mailpit on 127.0.0.1 for `make test-db`, where the end-to-end test seals with the OpenBao key and reads signing codes through Mailpit's API | |

For example: `INKLESS_DATABASE_URL='postgres://postgres@postgres:5432/postgres?sslmode=disable' docker compose --profile postgres up`. `make docker-build`, `make docker-run` and `make docker-scan` (Trivy, failing on high or critical findings) wrap the image commands.

## Storage

| Scheme | Driver | Notes |
|---|---|---|
| `sqlite:PATH` | modernc.org/sqlite (pure Go, no cgo) | Default. WAL mode, one writer at a time. **Single instance only.** |
| `postgres://`, `postgresql://` | pgx | Any number of instances. |
| `mysql://user:pass@host:port/db?params` | go-sql-driver/mysql | Any number of instances. MySQL 8 or later. Default isolation READ COMMITTED. |

- Each driver embeds its migrations and applies them on open, under a database-level lock (PostgreSQL advisory lock, MySQL `GET_LOCK`). The migration table is `inkless_migrations`. Each migration file runs in one transaction, so a failed one leaves no trace and is retried on the next start. MySQL commits at every DDL statement, so there a failed file can leave earlier statements applied.
- The service never takes row locks. Concurrent changes are detected by version columns and conditional updates, retried, and surfaced as `409 conflict` if they keep losing. Workers claim webhook deliveries, and the sealing of each completed request, with a conditional update and a 2-minute lease, so several instances can run jobs at once without sealing a request twice.
- Back up the database: it holds requests, events, personal data, application credentials, the code secret and published key material. Development keys also live there. Documents and artifacts are in the blob store (below); back up both together.

### Writing a driver

Implement `storage.Store` and register it from `init` with `storage.Register("scheme", open)`. A driver for a `database/sql` database can reuse `storage/sqlstore` and supply a `Dialect` and migrations, as the three built-in drivers do. Run `storagetest.Run` from the driver's tests. Every driver must pass that suite, including its concurrency cases.

## Document storage

Uploaded PDFs, `final.pdf` and `evidence.zip` are stored in a blob store selected by `INKLESS_BLOB_URL`; the database keeps only their SHA-256 digests. Objects are keyed by content (`sha256/<hex>`). Writing an existing object again keeps it if it is intact and replaces it if it is damaged, so uploading the same PDF again repairs it. The service writes the object before the database row, so a crash leaves at most an unreferenced object. It checks the SHA-256 of every object it reads and fails with `500 internal` if it does not match its key, so a damaged or replaced object is never served or sealed.

| URL | Store | Notes |
|---|---|---|
| `file:PATH` | Local directory | Default `file:blobs`, relative to the working directory (`/data/blobs` in the Docker image, on the `/data` volume). Writes are atomic (temp file, fsync, rename), files are mode 0600 and directories 0700. **Single instance only**, unless PATH is a shared file system with atomic rename. Production accepts it. |
| `s3://bucket[/prefix]?region=R&endpoint=URL&path_style=true` | S3 or any S3-compatible store | Any number of instances. `endpoint` and `path_style` are for stores other than AWS S3. Objects are at most 64 MiB. |

- **Credentials** for S3 come from the AWS SDK default chain (`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, `AWS_PROFILE`, or an instance or task role), never from the URL. The service needs `s3:GetObject`, `s3:PutObject` and `s3:ListBucket` on the bucket (without it a missing object reads as access denied). `inkless blobs gc` also needs `s3:DeleteObject`.
- **Encryption at rest** is the store's job, as for the database. For S3 use a bucket with SSE-KMS (default encryption with a KMS key) and block all public access. For disk use an encrypted volume.
- **Location**: use one bucket in one EU region, in the same region as the database, so documents and personal data stay in the EU.
- **Backups** must cover the database and the blob store together. A row whose object is missing cannot be served or sealed. Enable versioning or replication on the bucket as your retention policy requires.
- **Unreferenced objects**: `inkless blobs gc [-older-than 24h] [-dry-run]` deletes objects that no document or artifact refers to and that were last written before the grace period (at least 1 hour), such as uploads whose database write failed. It reads `INKLESS_DATABASE_URL` and `INKLESS_BLOB_URL`; run it from cron. With bucket versioning, deleted objects stay as noncurrent versions until a lifecycle rule expires them.
- **Upgrading from v0.1.0-rc versions**: the migration makes the old content columns nullable. Existing rows keep their bytes in the database and are still served from there; only new documents and artifacts go to the blob store.

## Retention
Inkless deletes nothing except idempotency records after 24 hours and, when you run `inkless blobs gc`, blob store objects nothing refers to. Documents (database rows and blob store objects), requests, events, artifacts and personal data (signer names, emails, IP addresses, user agents) are kept until you delete them. Version 0.1 has no deletion API. Set your retention policy before production and apply it at the database level. Keep the evidence and final PDF for as long as you may need to prove a signature, and delete personal data when your policy requires it.
