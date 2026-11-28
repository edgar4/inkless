# ADR 0007: Strict PAdES baseline B-T seal

Status: accepted, date 2026-11-28

## Decision

pdfsign still builds the incremental update (summary page, signature field, DocMDP, xref) and reserves the signature slot. `internal/seal/cades.go` then replaces the signature:

- `/SubFilter /adbe.pkcs7.detached` is overwritten in place with `/SubFilter /ETSI.CAdES.detached` (same length, so offsets and the byte range are unchanged).
- The CMS is built by Inkless over the existing byte range (whole file except `/Contents`). Signed attributes: content-type, message-digest, ESS signing-certificate-v2. No `signing-time`; the claimed time is the signature dictionary's `/M`.
- The RFC 3161 token over the signature value is added as the `signature-time-stamp` unsigned attribute, via `internal/tsa`.
- pdfsign gets a placeholder signer and no TSA URL, so the real key signs once and `/M` is written. The slot is enlarged for the token.
- Any `crypto.Signer` with an ECDSA (P-256, SHA-256) or RSA (PKCS#1 v1.5, SHA-256) certificate works.

Reason: the `digitorus/pkcs7` version compatible with Go 1.26 always adds `signing-time`, and pdfsign hard-codes the SubFilter. Newer versions require Go 1.27 (ADR 0001), and upstream patches and `replace` are out of scope (`go install ...@version` must work). A fork of pdfsign's sign package (about 1500 lines) was rejected as more code to carry.

## Checks

- `internal/seal` tests (ECDSA and RSA): exactly one `ETSI.CAdES.detached`, no `adbe.pkcs7.detached`, signed attribute OIDs are exactly the three above, the only unsigned attribute is signature-time-stamp, `/M` present, byte range covers the whole file, final PDF starts with the original bytes, two pages.
- pdfsign's verifier accepts the ECDSA seal: signature valid, trusted, timestamp valid and trusted.
- `qpdf --check` passes. `pdfsig` reports "ETSI.CAdES.detached", "Total document signed", "Signature is Valid".
- `verify/` does not inspect the SubFilter, so it accepts both. The committed fixture still uses the old SubFilter and still verifies.

## Gap

Production seals with ECDSA P-256 ([ADR 0008](0008-one-kms-key.md)); the ECDSA path is verified cryptographically in tests and by pdfsig.

The EU DSS validator was not run (not available locally). Strict-baseline classification by DSS is unconfirmed; run it on a sealed file before v0.1.0. The RSA path is checked structurally, not cryptographically, by the tests.
