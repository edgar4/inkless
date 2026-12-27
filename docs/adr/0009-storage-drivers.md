---
title: "Why Inkless starts with SQLite"
description: "Design decision 0009: Inkless defaults to SQLite and supports PostgreSQL and MySQL through storage drivers that run the same test suite."
---

# Why Inkless starts with SQLite

Decision 0009 · Accepted 2026-11-28

The first server required PostgreSQL. We wanted people to try Inkless without setting up a database. With `INKLESS_DATABASE_URL` unset, Inkless uses `sqlite:inkless.db` in the working directory. Run one server per SQLite file because SQLite allows one writer at a time. For several servers, use PostgreSQL or MySQL.

## How drivers share code

The URL selects the driver. Inkless uses modernc.org/sqlite for SQLite, pgx for PostgreSQL and go-sql-driver for MySQL. Each supplies its SQL dialect to `storage/sqlstore`. SQLite and PostgreSQL share the schema there, and MySQL supplies its own. All store time as whole Unix microseconds to compare it consistently.

The service sees only `storage.Store` and `Tx`. Drivers that use `database/sql` can reuse the shared code. Others can implement `Store` directly. Every driver runs `storage/storagetest`.

## When two updates arrive together

Inkless checks the version it read before it writes. If another update got there first, the driver returns `storage.ErrConflict`. Inkless retries the transaction up to 10 times before returning `409 conflict`. Unique IDs, event sequence numbers and idempotency keys prevent duplicates.

A webhook worker reserves a delivery for two minutes by moving the next attempt time forward. It sends outside the transaction and saves the result only while it still owns the reservation.
