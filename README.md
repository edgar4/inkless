# Inkless

Inkless is a standalone document-signing service and verification library in Go. Applications upload a PDF, define signers and receive events. Inkless runs the signing ceremony (review, consent, email code, sign or decline), seals the final PDF, and produces an evidence package that anyone can verify offline.

Inkless knows nothing about the applications that use it. They pass an opaque `external_ref` and `metadata`.

## Status

Early development. Not ready for production use.

| Milestone | Scope | State |
|---|---|---|
| I0 | Repo, ADRs, seal spike (CMS signature with RFC 3161 timestamp), draft threat model and evidence format | done |
| I1 | `evidence/`, `verify/`, `inkless verify` CLI, synthetic fixture generator | done |
| I2 | Service: API v1, Postgres, ceremony with email code, events and webhooks, artifacts, `docker compose up` | done |
| I3 | KMS signer, production TSA, signed key list, rotation, Go client, `v0.1.0` | planned |

## Run locally

```bash
docker compose up --build
```

Development only: dev keys, a built-in test TSA, and email codes written to the log. See [docs/integration.md](docs/integration.md) and [api/openapi.yaml](api/openapi.yaml).

Tests that need Postgres use `INKLESS_TEST_DATABASE_URL` (a role that may create databases) or start a temporary cluster with local `initdb` and `pg_ctl`; without either they skip.

```bash
go test ./...
go run ./examples/e2e
```

## Verify a package

```bash
go run ./cmd/inkless verify \
  -root "$(cat testdata/fixture/root.txt)" \
  -seal-ca testdata/fixture/seal-ca.pem \
  -tsa-ca testdata/fixture/tsa-ca.pem \
  testdata/fixture/evidence.zip
```

Each check reports `passed`, `failed` or `indeterminate`. See [docs/verification.md](docs/verification.md).

Generate a fresh synthetic fixture:

```bash
go run ./cmd/inkless-fixture -out /tmp/inkless-fixture
```

## Layout

```
api/openapi.yaml      API v1 contract
cmd/inkless/          serve | verify | app create | keys dev-init
cmd/inkless-fixture/  synthetic fixture generator
client/               Go client and webhook receiver helper
evidence/             evidence format types, canonicalisation, key list, builder
verify/               offline verification library
internal/service      requests, ceremony logic, events, webhooks, finalisation
internal/store        Postgres pool and migrations
internal/httpapi      API v1 handlers
internal/ceremony     hosted signing pages
internal/server       HTTP handler assembly
internal/seal         PDF seal and summary page (one incremental update)
internal/pdf          upload checks
internal/signer       key loading; file signer for development
internal/tsa          RFC 3161 client
internal/mail         mailer interface and dev log mailer
internal/devpki       in-memory dev keys, certificates and TSA
internal/fixture      synthetic PDFs and packages
internal/testenv      in-process service, throwaway Postgres, scripted browser
examples/e2e/         two signers, sequential, end to end
testdata/fixture/     committed synthetic package and public trust data
docs/                 threat model, evidence format, verification, integration, ADRs
```

## Data policy

The repository holds synthetic data only: no real documents, personal data, credentials or private keys. Dev keys are generated at runtime, in memory or by `inkless keys dev-init` into a Docker volume or local directory; `*.key` is git-ignored.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
