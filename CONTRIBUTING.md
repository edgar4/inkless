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
make ci       # what CI runs: tidy check, vet, lint, race tests, coverage, govulncheck, build
make test-db  # storage and acceptance tests on SQLite, PostgreSQL, MySQL, MinIO, OpenBao and Mailpit
make fmt      # gofumpt and goimports
make dss      # validate seals with EU DSS in Docker (slow on first run; also run weekly in CI)
```

`make test-db` runs the end-to-end signing flow on every database with the OpenBao Transit key and real SMTP to Mailpit. If ports 1025 or 8025 are taken, use `make test-db MAILPIT_PORT=18025 MAILPIT_SMTP_PORT=11025`. `make dss` seals with a development key; prefix it with `INKLESS_TEST_SIGNING_KEY=<key URL>` (and `VAULT_TOKEN` for Transit) to validate a seal made by a key provider.

Changes to `storage/`, `internal/service/` or `internal/signer/` must pass `make test-db`, and changes to `internal/seal/` must pass `make dss`. Lint findings are fixed, not suppressed. A remaining `//nolint` names its linter and gives a reason. New packages or imports between packages need an entry in `internal/arch` ([docs/architecture.md](docs/architecture.md#dependency-rules)).

By contributing you agree that your contribution is licensed under the Apache License 2.0.

## Documentation

Edit the Markdown in `docs/`. Add new pages to the navigation in `mkdocs.yml`. To preview the site, run these commands from the repository root in a Python virtual environment.

```bash
pip install mkdocs-material==9.8.3 mkdocs==1.6.1
mkdocs serve
```

Open the local address printed by MkDocs. Run `mkdocs build --strict` to check links before opening a pull request.
