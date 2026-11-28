# Contributing

Issues and pull requests are welcome. For anything larger than a fix, open an issue first so the design can be agreed.

## Rules

- **Synthetic data only.** Never commit real documents, personal data, credentials or private keys, including in tests, fixtures and issue reports. Use `example.test` addresses and the generators in `internal/fixture` and `internal/devpki`.
- **Keep the evidence format stable.** `testdata/fixture/` is a committed package that must keep verifying. Format changes need a new format version and an ADR in `docs/adr/`.
- **Record contract changes.** Changes to the API, events or CLI go in [docs/integration.md](docs/integration.md#contract-changes) with the reason, and in `api/openapi.yaml`.
- **No `replace` directives** in `go.mod`: `go install github.com/edgar4/inkless/cmd/inkless@version` must work.
- Prefer the standard library and small, explicit code. Comment only what the code cannot say.

## Checks

```bash
gofmt -l .
go vet ./...
go test ./...
```

Storage and acceptance tests run on SQLite by default. Changes to `storage/` or `internal/service/` must also pass on PostgreSQL and MySQL:

```bash
docker compose --profile test up -d postgres mysql
INKLESS_TEST_POSTGRES_URL='postgres://postgres@127.0.0.1:15432/postgres?sslmode=disable' \
INKLESS_TEST_MYSQL_URL='mysql://root@127.0.0.1:13306/' go test ./...
```

By contributing you agree that your contribution is licensed under the Apache License 2.0.
