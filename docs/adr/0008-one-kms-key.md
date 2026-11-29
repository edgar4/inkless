# ADR 0008: One P-256 KMS key for seal and evidence

Status: accepted, date 2026-11-28. Supersedes the seal key type in [ADR 0003](0003-key-types.md). Amended by [ADR 0011](0011-key-providers.md): the key may come from any key provider.

## Decision

Production uses a single AWS KMS key of type `ECC_NIST_P256` (usage `SIGN_VERIFY`). It signs the PDF seal (ECDSA with SHA-256 in CAdES) and the evidence JWS (ES256). The key-list root stays a separate offline P-256 key. Development keys (`internal/devpki`) use P-256 throughout.

## Reasons

- Configuration: production needs one key reference (`INKLESS_KMS_KEY`), not two.
- The evidence format requires ES256, so the evidence key must be P-256; RSA for the seal would need a second key.
- ECDSA P-256 is valid in PAdES and supported by current readers and validators.

## Consequences

- The seal certificate must be issued for an EC P-256 key. A CA that issues only RSA document-signing certificates cannot be used.
- One key compromise affects both seal and evidence. Response is the same for both: mark the kid compromised in the key list, revoke the certificate at the CA, rotate ([key-management.md](../key-management.md)).
- The RSA code path in `internal/seal` stays for other `crypto.Signer`s and is tested structurally only (ADR 0007).
