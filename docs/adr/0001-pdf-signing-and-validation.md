# ADR 0001: PDF signing with digitorus/pdfsign, own seal validation

Status: accepted, date 2026-11-28

## Decision

- **Signing:** `github.com/digitorus/pdfsign` `v1.0.0-rc1`, low-level `sign.SignWithData`. It appends a single incremental update (so `final.pdf` starts with the original bytes), writes a CMS signature with the ESS signing-certificate-v2 attribute, embeds an RFC 3161 signature timestamp, and accepts any `crypto.Signer`, so a KMS key can be plugged in later.
- **Validation:** Inkless's own seal check in `verify/`, built on `digitorus/pdf` (parsing), `digitorus/pkcs7` (CMS), `digitorus/timestamp` (RFC 3161) and `crypto/x509` (chains). No hand-written cryptography.
- The seal tests (`internal/seal/seal_test.go`) cross-check every seal with pdfsign's verifier, and with qpdf and poppler's `pdfsig` when `INKLESS_EXTERNAL_VALIDATORS=1`.

## Why not pdfsign's verifier as the verifier

- It marks the issuer trusted when *any* certificate embedded in the CMS chains to a root, not specifically the signer's.
- It uses one root pool for both seal and TSA certificates; Inkless keeps them separate.
- It does not require the signed byte range to reach the end of the file. Inkless reports appended bytes as an integrity failure.

## Version pin

`v1.0.0-rc2` and later, and the current `digitorus/pkcs7` and `digitorus/timestamp`, require Go 1.27. Inkless targets Go 1.26 to match its first integrator, so it is pinned to `v1.0.0-rc1` with the dependencies it declares. Review the pin when the integrator moves to Go 1.27.

## Consequences and gaps

- pdfsign writes `/SubFilter /adbe.pkcs7.detached` and a `signing-time` signed attribute, which PAdES baseline (ETSI EN 319 142-1) forbids. Inkless replaces that CMS after pdfsign lays out the file; see ADR 0007.
- It is a release candidate from a small maintainer team. Each upgrade must pass the seal tests and the committed fixture.
- pdfcpu was not adopted for signing. It was not needed for upload inspection either: page count and encryption detection use `github.com/digitorus/pdf`, the reader pdfsign builds on (`internal/pdf`).
