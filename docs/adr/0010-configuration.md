# ADR 0010: Environment-only configuration

Status: accepted, date 2026-11-28. Amended by [ADR 0011](0011-key-providers.md) (`INKLESS_SIGNING_KEY` replaces `INKLESS_KMS_KEY`). Replaces `INKLESS_ENV`, `INKLESS_KEYS_DIR`, `INKLESS_BASE_URL` and `INKLESS_SECRET` used before v0.1.0-rc.1.

## Decision

- No config file. `inkless serve` reads a few environment variables ([operations.md](../operations.md#configuration)); limits and timeouts are built in.
- Development mode is inferred, not configured: it applies when `INKLESS_KMS_KEY` is unset and the public URL's host is local (`localhost`, `127.0.0.1`, `::1`, `*.localhost`, `*.test`). It uses synthetic keys stored in the database, a built-in test TSA and a log mailer.
- Any other public URL is production: `INKLESS_KMS_KEY`, `INKLESS_SMTP_URL` and `INKLESS_TSA_URL` are required, the URL must be https, and `serve` refuses to start otherwise. Development keys can never be selected for a non-local URL.
- The server secret (for hashing signing codes) is generated on first start and stored in the database.
- Applications, API keys, webhook URLs and secrets, and published public key material live in the database and are managed with `inkless apps` and `inkless keys`.

## Consequences

- A zero-setting `inkless serve` works on a laptop and cannot be exposed under a public hostname by mistake with dev keys.
- Anyone with database write access can change applications and published key material; this was already true of the data the service trusts.
