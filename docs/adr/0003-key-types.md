# ADR 0003: RSA-3072 seal key, P-256 for evidence and key list

Status: superseded by [ADR 0008](0008-one-kms-key.md) for the seal key type, date 2026-11-28

## Decision

| Key | Type | Algorithm | Why |
|---|---|---|---|
| PDF seal | RSA 3072 | RSASSA-PKCS1-v1_5 with SHA-256 | Widest support across PDF readers and validators. RSA is still the default for document-signing certificates from public CAs. |
| Evidence signing | EC P-256 | ES256 (JWS) | Required by the evidence format. Small signatures. |
| Key-list root (offline) | EC P-256 | ES256 | Same JOSE stack. Pinned by RFC 7638 thumbprint. |

AWS KMS (`RSA_3072` with `RSASSA_PKCS1_V1_5_SHA_256`, `ECC_NIST_P256`) and GCP KMS (`RSA_SIGN_PKCS1_3072_SHA256`, `EC_SIGN_P256_SHA256`) both support all three, so this choice does not decide the KMS provider. That decision stays open; signing goes through `crypto.Signer`.

## Consequences

- The seal certificate must come from a CA whose roots verifiers configure (`-seal-ca`). Whether that is a private Inkless CA or a CA trusted by Adobe (AATL) is open and affects what Acrobat shows. The verifier works with either.
- Dev keys (`internal/devpki`) mirror these types and exist only in memory. Dev CAs use P-256 for speed. That does not affect the leaf algorithm.
- P-256 for the seal is acceptable to modern readers. If the seal CA only issues EC certificates, revisit this ADR.
