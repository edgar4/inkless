# ADR 0009: Storage interface with SQLite default

Status: accepted, date 2026-11-28. Replaces the PostgreSQL-only store of the first service implementation.

## Decision

- `storage` defines one domain-level interface (`Store`, `Tx`) with no SQL in it, and a driver registry keyed by URL scheme, like `database/sql`.
- Drivers: `sqlite` (modernc.org/sqlite, pure Go, default), `postgres` (pgx), `mysql` (go-sql-driver). Each embeds its own migrations. `storage/sqlstore` holds the shared `database/sql` implementation; drivers supply a dialect.
- `INKLESS_DATABASE_URL` selects the driver by scheme. Unset means `sqlite:inkless.db` in the working directory.
- No row locks (`SELECT ... FOR UPDATE`). Requests, sessions, challenges and webhook deliveries carry a version (or lease time) and are updated conditionally. A lost update returns `storage.ErrConflict`; the service retries the whole transaction up to 10 times, then answers 409 `conflict`. Unique constraints guard ids, event sequence numbers and idempotency keys.
- Webhook workers claim a delivery by conditionally moving its next attempt time forward (a 2-minute lease), send outside the transaction, and record the result only if the lease is still theirs.
- `storage/storagetest` is a conformance suite every driver runs.

## Consequences

- SQLite allows one writer at a time and is single-instance: run one `inkless serve` per SQLite file. Use Postgres or MySQL for more than one instance.
- Times are stored as integer Unix microseconds so all drivers compare them the same way.
- New drivers need only a dialect and migrations if they speak `database/sql`, or a full `Store` implementation otherwise.
