# ADR 0011: Signing key providers selected by URL

Status: accepted, date 2026-11-30. Amends [ADR 0008](0008-one-kms-key.md) and [ADR 0010](0010-configuration.md): the one P-256 key may live outside AWS KMS, and `INKLESS_SIGNING_KEY` replaces `INKLESS_KMS_KEY`.

## Decision

- `INKLESS_SIGNING_KEY` is a URL. Its scheme selects a key provider registered with `signer.RegisterKeyProvider`, like the storage and blob drivers. `inkless keys add` and `keys csr` take the same URL as `-key`.
- Providers:

| Scheme | Key held in | Key extractable from the host | Use and audit trail |
|---|---|---|---|
| `awskms:KEY` | AWS KMS | No | IAM `kms:Sign`; CloudTrail |
| `transit://HOST/MOUNT/KEY` | OpenBao or HashiCorp Vault Transit (`ecdsa-p256`) | No | Token policy on `MOUNT/sign/KEY`; the server's audit device |
| `file:PATH` | A PKCS#8 PEM file | Yes | File permissions; none |

- The Transit provider speaks the HTTP API directly with no SDK. It pins the key version that was latest at start, so a Transit rotation takes effect only after `keys add`, a new certificate, `keys publish` and a restart, the same as any other rotation. `transit+http://` is allowed only to loopback.
- The key type stays ECDSA P-256 for every provider. Verifiers and the evidence format do not change.
- PKCS#11 (hardware security modules) is not included: it needs cgo, which the static build and distroless image exclude.

## Reasons

- Production need not depend on a commercial cloud. OpenBao is open source and self-hosted and keeps the property KMS gave: the key cannot be copied off the server and every use is logged.
- A file key gives the smallest deployment, for operators who accept its weaker protection.
- Signing already went through `crypto.Signer`; only configuration and the CLI were tied to AWS.

## Consequences

- A stolen file key can sign evidence and seals until it is marked compromised in the key list. Detection then depends on the operator noticing; nothing logs its use. Keep the file on a secrets mount readable only by the service, never in the database or image.
- With Transit, availability of signing depends on the OpenBao or Vault server, as it did on KMS. Sealing retries while it is down.
- Operators upgrading from v0.1.0 set `INKLESS_SIGNING_KEY=awskms:<key id>`; `serve` refuses to start while `INKLESS_KMS_KEY` is set and names the replacement.
