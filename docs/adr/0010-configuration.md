# Why Inkless uses environment variables

Decision 0010 · Accepted 2026-11-28

Running `inkless serve` with no settings should start a working local server. A public server should refuse to start with test keys. [Environment variables](../operations.md#configuration) handle both cases. Limits and timeouts are built in.

## What stays local

Without a signing key, Inkless starts in development mode for `localhost`, `127.0.0.1`, `::1`, `*.localhost` and `*.test`. It creates test keys, runs a test timestamp service and logs email codes by default.

For a public host, supply an HTTPS address, signing key, SMTP relay and HTTPS timestamp provider. The server checks these at startup.

## What lives in the database

Inkless generates a secret for hashing codes on first start. The database holds that secret, app registrations, hashed API keys, webhook URLs and secrets, and published key information. Use `inkless apps` and `inkless keys` to manage them. Anyone who can write to the database can change those settings.

## Older installations

This decision retired `INKLESS_ENV`, `INKLESS_KEYS_DIR`, `INKLESS_BASE_URL` and `INKLESS_SECRET` before v0.1.0-rc.1. [Decision 0011](0011-key-providers.md) later replaced `INKLESS_KMS_KEY` with `INKLESS_SIGNING_KEY`.
