# Contribute to Inkless

For a small fix, open a pull request. For a larger change, open an issue first so we can agree on the approach. [Report security issues privately](SECURITY.md).

## Before you start

Use made-up data everywhere, including tests and issue reports. Use `example.test` addresses and generate samples with `internal/fixture` and `internal/devpki`. Never commit real documents, personal details, credentials or private keys.

## What to update

| If you change… | Also update… |
| --- | --- |
| The API, events or command line | [The API reference](api/openapi.yaml) and [upgrade notes](docs/integration.md#contract-changes). Explain why the behavior changed. |
| The evidence format | Give it a new version and [record the decision](docs/adr). The package in `testdata/fixture/` must still verify. |
| Packages or imports between them | Add the [allowed dependencies](docs/architecture.md#dependency-rules) in `internal/arch`. |
| Documentation | Edit the Markdown in `docs/`. Give each new page a `title` and `description`, and add it to `nav` and the `llmstxt` sections in `mkdocs.yml`. |

Prefer small changes and the Go standard library. Explain unusual decisions only when the code can't express them. Keep `go.mod` free of `replace` directives so `go install github.com/edgar4/inkless/cmd/inkless@version` works.

## Checks

Run `make fmt` for gofumpt and goimports, then `make ci` for module, format and lint checks, race tests, coverage, govulncheck, the build and an image scan. It needs Docker. Fix lint findings. Any remaining `//nolint` needs the linter's name and a reason.

### Storage, service or signing key changes

Changes in `storage/`, `internal/service/` or `internal/signer/` must pass `make test-db`. It tests SQLite, PostgreSQL, MySQL and MinIO and signs documents with OpenBao Transit. It also enforces the coverage minimum; CI runs it on every pull request. Test mail goes to Mailpit.

If ports 1025 or 8025 are busy, run `make test-db MAILPIT_PORT=18025 MAILPIT_SMTP_PORT=11025`.

### API, deployment and client changes

After changing `api/openapi.yaml`, run `npm install && npm run generate && npm test` in `clients/typescript`. CI fails if the generated types are out of date.

Changes in `deploy/` must pass `deploy/test/drill.sh sqlite` and `deploy/test/drill.sh postgres`. Build the image first with `make docker-build`. Each drill backs up, deletes every volume, restores and checks the documents are back.

### PDF seal changes

Changes in `internal/seal/` must pass `make dss`. This runs EU DSS in Docker and can take a while the first time. CI also runs it weekly. It uses a development key by default. To test a real provider, set `INKLESS_TEST_SIGNING_KEY` to the key URL and supply `VAULT_TOKEN` for Transit.

## Documentation

From the repository root, activate a Python virtual environment and run the following commands.

```bash
pip install mkdocs-material==9.8.3 mkdocs==1.6.1 mkdocs-git-revision-date-localized-plugin==1.8.0 mkdocs-llmstxt==0.5.1 neoteroi-mkdocs==1.2.0
mkdocs serve
```

Open the local address printed by MkDocs. Run `mkdocs build --strict` to check links before opening a pull request.

## License

By contributing, you agree to license your contribution under the [Apache License 2.0](LICENSE).
