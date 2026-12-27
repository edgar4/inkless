---
title: "Server settings, backups and maintenance"
description: "Look up every Inkless server setting and built-in limit, run the Docker image, choose a database, back up and restore, and decide what to keep."
---

# Configure and maintain Inkless

For a first installation, follow [production setup](production.md). For an existing server, use this page to look up settings, [check limits](#built-in-limits), [back up and restore](#back-up-and-restore) or [plan what to keep](#retention).

<a id="configuration"></a>

## Server settings

Set environment variables before starting `inkless serve` or `inkless dev`. There is no configuration file. With the [deployment templates](production.md#7-run), put them in `.env`. `serve` needs a public HTTPS address, signing key, mail relay and timestamp service, and `dev` needs none of them.

| Variable | Default | When to set it |
|---|---|---|
| `INKLESS_DATABASE_URL` | `sqlite:inkless.db` (`sqlite:.inkless/dev.db` for `inkless dev`) | `postgres://...` or `mysql://...` for more than one instance |
| `INKLESS_BLOB_URL` | `file:blobs` (`/data/blobs` in the Docker image, `.inkless/blobs` for `inkless dev`) | `s3://bucket[/prefix]?region=...` for more than one instance. Use `file:` for one instance |
| `INKLESS_ADDR` | `:8080` (`127.0.0.1:8080` for `inkless dev`) | Choose the address and port the server listens on. |
| `INKLESS_WEBHOOK_PRIVATE` | `false` | `true` lets production webhooks reach private (10/8, 172.16/12, 192.168/16, fc00::/7) and shared (100.64/10) addresses, for receivers on an internal network |
| `INKLESS_PUBLIC_URL` | for `inkless dev`, `http://<listen host>:<port>` (`localhost` for an unspecified host) | required, `https://` |
| `INKLESS_SIGNING_KEY` | for `inkless dev`, development keys | required: a P-256 key URL, `transit://host:8200/transit/seal`, `awskms:alias/inkless` or `file:/run/secrets/seal.key` ([key providers](key-management.md#key-providers)) |
| `INKLESS_SMTP_URL` | for `inkless dev`, the log mailer | required: `smtp://user:pass@host:587?from=address` (STARTTLS) or `smtps://` |
| `INKLESS_TSA_URL` | for `inkless dev`, the built-in test TSA | required: `https://` RFC 3161 TSA URL |
| `INKLESS_TRUST_PROXY` | `false` | Use `true` only with a trusted proxy. Values must pass `strconv.ParseBool`. |

### How to tell which mode is running

`inkless serve` runs in production mode and refuses to start until the four required settings are in place. `inkless dev` runs in development mode: it saves test keys in the database on first start, serves a test timestamp authority at `/dev/tsa` and allows local webhook receivers. It refuses a signing key and any public host other than `localhost`, `127.0.0.1`, `::1`, `*.localhost` or `*.test`.

`inkless dev` also creates or reuses a dev app, writes its settings to `.inkless/dev.env` (readable only by you) and prints a sample signing link.

By default, `inkless dev` listens only on this computer and writes email codes and invitation links to the log with the recipient partly hidden. Set `INKLESS_SMTP_URL` to send mail instead. Development mode refuses a database that contains published production keys.

### Email and AWS credentials

Use `smtp://` for STARTTLS (port 587) or `smtps://` for implicit TLS (port 465). Inkless uses TLS 1.2 or later and never sends credentials without it. Only a loopback relay or a development server can use plain text. Without `from=`, the sender is `inkless@<public host>`.

AWS KMS and S3 use the AWS SDK's usual credentials and region settings. You can use `AWS_REGION`, `AWS_PROFILE`, environment credentials or an instance or task role.

### Which commands need database access?

- `inkless apps` manages app registrations, keys and webhook secrets. Use `create`, `list`, `update`, `rotate-key` or `rotate-secret`. When `INKLESS_DATABASE_URL` is unset and `.inkless/dev.db` exists with no `inkless.db` beside it, it uses the `inkless dev` database, and a command without an app ID uses the dev app.
- `inkless keys trust` uses the same database. `inkless keys publish` uses `INKLESS_DATABASE_URL` or its default, like `serve`, and never the `inkless dev` database. Neither needs access to the document store.
- `inkless doctor` uses the same database and `INKLESS_BLOB_URL`, or the documents `inkless dev` keeps in `.inkless/blobs`.
- `inkless blobs gc` deletes files, so it never guesses: it uses `INKLESS_DATABASE_URL` and `INKLESS_BLOB_URL` or their defaults, like `serve`. To clean up after `inkless dev`, set both.
- [`inkless api`](integration.md#cli) calls a running server using `INKLESS_API_KEY` and `INKLESS_API_URL`. Unset values come from `.inkless/dev.env`, and the address defaults to `http://127.0.0.1:8080`.

Inkless creates its secret for hashing email codes on first start. Keep it with the rest of the database when you move or restore a server.

## Built-in limits

| Limit | Value |
|---|---|
| PDF upload | 20 MiB, 200 pages (for merged uploads: the whole body and the merged result; at most 2 merges at once, 30 seconds each) |
| Signers per request | 10 |
| `POST /v1/verify` | 64 MiB body, PDF limits on the PDF part, 30 seconds; One slot per two CPUs, with at least one slot. Timed-out work holds a slot until it stops. When full, Inkless returns `429 verify_busy`. |
| Session link | Single use. You have 10 minutes for the email flow or 2 minutes for `app_session`. |
| Signing session | A browser cookie keeps the session open for up to 30 minutes. Trust in an app login ends 30 minutes after login. |
| Email code | 6 digits, 10 minutes, 5 attempts and 3 sends per session |
| Per signer and request, across sessions | 10 opened session links, 10 code sends, 10 failed codes; the last locks the signer. All three reset 24 hours after the signer's last counted activity |
| Idempotency keys | kept 24 hours; a key still in progress after 5 minutes (for example after a crash) is taken over by the next retry |
| Webhook retries | Up to 8 at once for 72 hours. The delay starts at 10 seconds and doubles up to 6 hours. |
| Webhook destinations (production) | loopback, link-local and AWS IPv6 metadata (`fd00:ec2::254`), unspecified and multicast addresses refused at connect time; private and shared addresses too unless `INKLESS_WEBHOOK_PRIVATE=true` |
| HTTP server | 10 s to read headers, 64 KiB of headers, 2 min read, write and idle |
| Sealing retries | Up to 10 per run. Retries start after 5 seconds and double up to 10 minutes. |
| Webhook HTTP timeout | 15 seconds |
| TSA | 30 seconds, 1 MiB response |
| Background jobs | expiry, sealing and webhooks run independently, every 2 seconds |

## Deployment

Follow the [setup guide](production.md) to register your app, publish keys and start the service. Put a reverse proxy in front of Inkless for HTTPS. Set `INKLESS_TRUST_PROXY=true` only when the proxy adds or replaces the client address in `X-Forwarded-For` and clients can't reach Inkless directly.

- **Check the process.** `GET /healthz` returns 200 while the process responds. `GET /readyz` also checks the database and document store, and returns 503 naming the failed check. Use it for load balancer probes.
- **Check the whole setup.** `inkless doctor` reads the same settings as `serve` and checks the database, document store, signing keys and seal certificate expiry, timestamp authority, mail login and webhook queue. It sends no email, doesn't touch requests and exits with status 1 if any check fails. Like `serve`, it updates the database to its own version on start, so run the same version as the server. Run it after each change and from your monitoring.
- **Trace a request.** Find the request ID in the JSON logs on standard error.
- **Stop safely.** Send `SIGTERM` to let requests and background work finish.
- **Protect stored data.** Inkless hashes API keys and codes. Encrypt the database and storage volumes to protect documents, personal details and webhook secrets.

## Docker

Release images support Linux on amd64 and arm64. Each comes with a list of software components (SBOM), a build record and a cosign signature. Replace `<version>` with the release tag you plan to use and check its signature.

```bash
cosign verify ghcr.io/edgar4/inkless:<version> \
  --certificate-identity-regexp '^https://github.com/edgar4/inkless/\.github/workflows/release\.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image runs as user 65532 without a shell. Its only volume, `/data`, is also the working directory. SQLite uses `/data/inkless.db` by default. Inkless listens on `:8080` and Docker runs `inkless healthcheck`, which calls `/readyz`.

The build uses `static-debian12:nonroot` pinned by digest, `CGO_ENABLED=0` and `-trimpath`. Supply secrets at runtime. To keep the root filesystem read-only, mount `/data` and provide temporary space at `/tmp` for large verification uploads.

```bash
docker run -d --read-only --tmpfs /tmp -v inkless-data:/data -p 8080:8080 \
  -e INKLESS_PUBLIC_URL=https://sign.example.test -e INKLESS_SIGNING_KEY=... -e INKLESS_SMTP_URL=... -e INKLESS_TSA_URL=... \
  ghcr.io/edgar4/inkless:<version>
```

### Run locally with Docker Compose

Run `docker compose up` from the repository. It runs [`inkless dev`](quickstart.md), so the logs show a sample signing link and the dev app's settings. It saves SQLite and PDFs in a volume, drops all capabilities, uses a read-only root filesystem and exposes ports only on this machine.

Read test emails in [Mailpit](http://localhost:8025). SMTP listens on `127.0.0.1:1025`. Change `MAILPIT_PORT` or `MAILPIT_SMTP_PORT` if either port is busy. For additional services, choose a profile below.

| Profile | Adds | Use with |
|---|---|---|
| `postgres` | PostgreSQL 17 | `INKLESS_DATABASE_URL='postgres://postgres@postgres:5432/postgres?sslmode=disable'` |
| `mysql` | MySQL 8.4 | `INKLESS_DATABASE_URL='mysql://root@mysql:3306/inkless'` |
| `s3` | MinIO on 127.0.0.1:19000 with the bucket `inkless-test` | `INKLESS_BLOB_URL='s3://inkless-test?region=us-east-1&endpoint=http://minio:9000&path_style=true'`, `AWS_ACCESS_KEY_ID=inkless-dev`, `AWS_SECRET_ACCESS_KEY=inkless-dev-secret` |
| `test` | PostgreSQL, MySQL, MinIO, OpenBao (127.0.0.1:18200, Transit key `inkless-test`, token `inkless-dev-token`) and Mailpit on 127.0.0.1 for `make test-db`, where the end-to-end test seals with the OpenBao key and reads signing codes through Mailpit's API | |

For example: `INKLESS_DATABASE_URL='postgres://postgres@postgres:5432/postgres?sslmode=disable' docker compose --profile postgres up`. `make docker-build`, `make docker-run` and `make docker-scan` (Trivy, failing on high or critical findings) wrap the image commands.

<a id="storage"></a>

## Choose a database

| Scheme | Driver | Notes |
|---|---|---|
| `sqlite:PATH` | modernc.org/sqlite (pure Go, no cgo) | Default. WAL mode, one writer at a time. **Single instance only.** |
| `postgres://`, `postgresql://` | pgx | Any number of instances. |
| `mysql://user:pass@host:port/db?params` | go-sql-driver/mysql | Any number of instances. MySQL 8 or later. Default isolation READ COMMITTED. |

### What happens on startup

SQLite and PostgreSQL share one set of database updates, and MySQL has its own. Inkless tracks them in `inkless_migrations` and applies them under a lock (a PostgreSQL advisory lock or MySQL `GET_LOCK`). Each file runs in a transaction. If an update fails, Inkless tries again on the next start. **Check MySQL before restarting** because it commits schema changes one statement at a time and may have applied part of a file.

During normal use, Inkless checks versions before saving changes. Repeated conflicts return `409 conflict`. Workers reserve each webhook or sealing job for two minutes. See [how simultaneous updates work](architecture.md#concurrency).

Back up requests, events, personal data, app credentials, the code secret and published keys with the rest of the database. Development keys live there too. Take a matching backup of the document store.

### Writing a driver

Implement `storage.Store` and register it from `init` with `storage.Register("scheme", open)`. A driver for a `database/sql` database can reuse `storage/sqlstore` and supply a `Dialect`, with its own migrations if the built-in schema doesn't fit, as the MySQL driver does. Run `storagetest.Run` from the driver's tests. Every driver must pass that suite, including its concurrency cases.

## Document storage

Set `INKLESS_BLOB_URL` to choose where Inkless keeps uploaded PDFs, `final.pdf` and `evidence.zip`. The database holds their SHA-256 digests. Each file has a name based on its contents (`sha256/<hex>`).

Inkless checks the digest every time it reads a file. If the contents don't match, it returns `500 internal` and won't serve or seal the file. Uploading the same PDF again can repair a damaged copy.

| URL | Store | Notes |
|---|---|---|
| `file:PATH` | Local directory | Default `file:blobs`, relative to the working directory (`/data/blobs` in the Docker image, on the `/data` volume). Writes are atomic (temp file, fsync, rename), files are mode 0600 and directories 0700. **Single instance only**, unless PATH is a shared file system with atomic rename. Production accepts it. |
| `s3://bucket[/prefix]?region=R&endpoint=URL&path_style=true` | S3 or any S3-compatible store | Any number of instances. `endpoint` and `path_style` are for stores other than AWS S3. Objects are at most 64 MiB. |

### Give the server access to S3

Use an instance or task role, `AWS_PROFILE` or `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. Keep credentials out of the URL.

For the permissions to grant, see the [S3 policy](production.md#s3).

<a id="back-up-documents-and-records-together"></a>

### Back up and restore

A database row alone can't restore a PDF. Back up the database and file store together. With the [deployment templates](production.md#7-run), `./backup.sh` stops Inkless for a few seconds, then writes the database and documents into one archive in `backups/`. `./restore.sh FILE` checks the archive, saves the current data to `backups/pre-restore-*.tar.gz`, replaces both with the archive, starts Inkless and runs `inkless doctor`. Copy archives off the host and practice a restore on another host. CI runs the same drill on SQLite and PostgreSQL with `deploy/test/drill.sh`.

With S3 or a managed database, use their own backups instead, taken at the same time. `./backup.sh` refuses to run when `INKLESS_DATABASE_URL` points to a PostgreSQL or MySQL server outside the templates, because its archive would lack the database. On disk, use an encrypted volume. On S3, block public access and use bucket encryption with a KMS key (SSE-KMS). Choose versioning or replication to match your retention policy. If your data must stay in the EU, keep the bucket and database in the same EU region.

Inkless no longer reads PDFs that a v0.1.0 release candidate saved inside the database. They stay there, in `documents.content`, `artifacts.final_pdf` and `artifacts.evidence`. Every later version keeps PDFs in the document store.

### Clean up unused files

Inkless writes a file before saving its database record. If the database write fails, a file can remain with no record pointing to it. Check what would be removed first.

```bash
inkless blobs gc -older-than 24h -dry-run
```

Check that `INKLESS_DATABASE_URL` and `INKLESS_BLOB_URL` point to the matching stores. Remove `-dry-run` to delete unreferenced files older than the grace period. The minimum is one hour. You can schedule this with cron. With S3 versioning, older versions remain until a lifecycle rule removes them.

<a id="retention"></a>

## Decide what to keep

Decide how long to keep signed documents and personal data before going live. Inkless clears retry records after 24 hours. File cleanup only removes unused objects. Neither deletes active records.

You decide when to remove PDFs, evidence packages, requests, events, names, email addresses, IP addresses and browser details. Apply your policy to the database and file store. Keep both finished files for as long as you need to check a signature.
