# Inkless

Inkless is a standalone document-signing service and verification library in Go. Applications upload a PDF, define signers and receive events. Inkless runs the signing ceremony (review, consent, email code, sign or decline), seals the final PDF, and produces an evidence package that anyone can verify offline.

Inkless knows nothing about the applications that use it. They pass an opaque `external_ref` and `metadata`.

## Status

Early development. Not ready for production use.

| Milestone | Scope | State |
|---|---|---|
| I0 | Repo, ADRs, seal spike (CMS signature with RFC 3161 timestamp), draft threat model and evidence format | done |
| I1 | `evidence/`, `verify/`, `inkless verify` CLI, synthetic fixture generator | done |
| I2 | Service: API v1, Postgres, ceremony with email code, events and webhooks, artifacts | planned |
| I3 | KMS signer, production TSA, signed key list, rotation, Go client, `v0.1.0` | planned |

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
cmd/inkless/          CLI (verify)
cmd/inkless-fixture/  synthetic fixture generator
evidence/             evidence format types, canonicalisation, key list, builder
verify/               offline verification library
internal/seal         PDF seal (incremental update, CMS, signature timestamp)
internal/tsa          RFC 3161 client
internal/devpki       in-memory dev keys, certificates and TSA (tests only)
internal/fixture      synthetic PDFs and packages
testdata/fixture/     committed synthetic package and public trust data
docs/                 threat model, evidence format, verification, ADRs
```

## Data policy

The repository holds synthetic data only: no real documents, personal data, credentials or private keys. Dev keys are generated in memory at runtime and discarded.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
