# Inkless

[![Go Reference](https://pkg.go.dev/badge/github.com/edgar4/inkless.svg)](https://pkg.go.dev/github.com/edgar4/inkless)
[![ci](https://github.com/edgar4/inkless/actions/workflows/ci.yml/badge.svg)](https://github.com/edgar4/inkless/actions/workflows/ci.yml)

Inkless is a self-hosted document-signing service and an offline verification library, written in Go.

Your application uploads a PDF and names the signers. Each signer verifies their email, opens the full document and chooses whether to sign. On the review page, **Draw your signature** lets them add a handwritten mark with a mouse, pen or finger. **Clear signature** lets them start over. Drawing is optional unless the sender [places signature fields](docs/integration.md#placing-signatures) on the document.

Inkless prints each mark below the signer's name on the signing summary. It seals the final PDF (PAdES with an RFC 3161 timestamp) and produces an evidence package. Anyone holding the published trust data can verify the package without contacting Inkless. Use it when signatures must stay in your own infrastructure and be checkable for years without depending on a vendor.

```mermaid
flowchart LR
  App[Your application] -->|API, webhooks| Inkless
  Signer((Signer)) -->|link, verification, consent| Inkless
  Inkless --> DB[(SQLite, PostgreSQL or MySQL)]
  Inkless -->|sign| KMS[Key provider: OpenBao, Vault, AWS KMS or file]
  Inkless -->|timestamp| TSA[TSA]
  Inkless --> Out[final.pdf + evidence.zip]
  Out -.->|offline| Verify[inkless verify]
```

## What it guarantees

When verification passes with correctly configured trust anchors:

- `final.pdf` and the evidence are byte-for-byte what Inkless sealed and signed, and `final.pdf` begins with exactly the bytes the signers were shown.
- The evidence existed no later than the timestamp, signed by a key that was valid and not compromised at that time.
- For each signer, the evidence records consent, the verification source (email code or [verified application session](docs/integration.md#reuse-a-verified-login-and-review)) and a sign event bound to the document.

It does **not** prove who was at the keyboard, only that someone with your application's session and access to the signer's inbox acted. The assurance level is an email-verified simple electronic signature. Inkless makes no claim about legal effect. See the [threat model](docs/threat-model.md).

## Install

```bash
go install github.com/edgar4/inkless/cmd/inkless@latest   # Go 1.27+
docker pull ghcr.io/edgar4/inkless:<version>              # signed multi-arch image
docker compose up                                         # from a clone: dev stack, mail in Mailpit at :8025
```

Release binaries with checksums are attached to each [GitHub release](https://github.com/edgar4/inkless/releases).

## Set up

```bash
inkless serve                                    # dev mode: http://127.0.0.1:8080, SQLite, synthetic keys, codes in the log
inkless apps create -name "My App" -origin http://localhost:3000 -webhook-url http://localhost:3000/hooks
```

Production needs `INKLESS_PUBLIC_URL` (https), `INKLESS_SIGNING_KEY` (an OpenBao or Vault Transit key, an AWS KMS key or a key file), `INKLESS_SMTP_URL` and `INKLESS_TSA_URL`. Set `INKLESS_DATABASE_URL` for PostgreSQL or MySQL and `INKLESS_BLOB_URL` for S3 (documents are stored on local disk by default). There is no config file. [Production setup](docs/production.md) walks through getting each prerequisite and running behind TLS. The full table and the key setup are in [operations](docs/operations.md) and [key management](docs/key-management.md).

Verify a package offline, here the committed synthetic fixture:

```bash
inkless verify -root "$(cat testdata/fixture/root.txt)" -seal-ca testdata/fixture/seal-ca.pem \
  -tsa-ca testdata/fixture/tsa-ca.pem testdata/fixture/evidence.zip
```

## Integrate

```go
c := client.New("https://sign.example.test", apiKey)
doc, _ := c.UploadDocument(ctx, pdf, client.IdempotencyKey())
req, _ := c.CreateSigningRequest(ctx, client.CreateSigningRequest{
	DocumentID: doc.ID, Routing: client.RoutingParallel, ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	Signers: []client.SignerInput{{Ref: "buyer", Name: "Synthetic Buyer", Email: "buyer@example.test", Order: 1}},
}, client.IdempotencyKey())
req, _ = c.Issue(ctx, req.ID, client.IdempotencyKey())
```

To sign several PDFs as one document, `c.UploadDocuments(ctx, [][]byte{a, b}, key)` merges them in order; `inkless merge -out out.pdf a.pdf b.pdf` does the same locally. Error handling is omitted for brevity. Sessions, webhooks and reconciliation are in the [integration guide](docs/integration.md); a complete program is in [examples/client](examples/client/main.go).

## Documentation

| Page | Contents |
|---|---|
| [integration.md](docs/integration.md) | API flow, idempotency, webhooks, reconciliation, Go client, contract changes |
| [production.md](docs/production.md) | Production setup step by step: signing key, root key, CA, TSA, SMTP and DNS, database, Docker Compose with Caddy |
| [operations.md](docs/operations.md) | Configuration, Docker, deployment, storage drivers, limits, retention |
| [key-management.md](docs/key-management.md) | Root key, signing key providers, seal certificate, rotation, compromise |
| [verification.md](docs/verification.md) | `inkless verify`, trust inputs, each check |
| [evidence-format.md](docs/evidence-format.md) | `evidence.zip` layout, canonical JSON, JWS, key list |
| [threat-model.md](docs/threat-model.md) | Guarantees, threats, mitigations, residual risks |
| [architecture.md](docs/architecture.md) | Packages, dependency rules, request lifecycle, concurrency |
| [adr/](docs/adr) | Architecture decisions |
| [api/openapi.yaml](api/openapi.yaml) | API v1 contract |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development, `make` targets, tests |

## Status

In `v0.2.0`, upgrade verifiers before servers. The new verifier reads both evidence formats. See the [upgrade notes](docs/integration.md#contract-changes) for operator changes. The API and the evidence format may still change before v1; every change is recorded in [integration.md](docs/integration.md#contract-changes). The PAdES seal is validated as baseline B-T with the EU DSS validator ([ADR 0007](docs/adr/0007-strict-pades.md)). Choosing a timestamp authority and a seal certificate for production is covered in [key management](docs/key-management.md).

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Licensed under the [Apache License 2.0](LICENSE).
