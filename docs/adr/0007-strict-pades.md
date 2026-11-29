# ADR 0007: Strict PAdES baseline B-T seal

Status: accepted, date 2026-11-28

## Decision

pdfsign still builds the incremental update (summary page, signature field, DocMDP, xref) and reserves the signature slot. `internal/seal/cades.go` then replaces the signature:

- `/SubFilter /adbe.pkcs7.detached` is overwritten in place with `/SubFilter /ETSI.CAdES.detached` (same length, so offsets and the byte range are unchanged).
- The CMS is built by Inkless over the existing byte range (whole file except `/Contents`). Signed attributes: content-type, message-digest, ESS signing-certificate-v2. No `signing-time`; the claimed time is the signature dictionary's `/M`.
- The RFC 3161 token over the signature value is added as the `signature-time-stamp` unsigned attribute, via `internal/tsa`.
- pdfsign gets a placeholder signer and no TSA URL, so the real key signs once and `/M` is written. The slot is enlarged for the token.
- Any `crypto.Signer` with an ECDSA (P-256, SHA-256) or RSA (PKCS#1 v1.5, SHA-256) certificate works.

Reason: pdfsign controls the CMS it writes, and the `digitorus/pkcs7` version first used always added `signing-time`. pdfsign also hard-codes the SubFilter. Upstream patches and `replace` are out of scope (`go install ...@version` must work). A fork of pdfsign's sign package (about 1500 lines) was rejected as more code to carry.

## Checks

- `internal/seal` tests (ECDSA and RSA): exactly one `ETSI.CAdES.detached`, no `adbe.pkcs7.detached`, signed attribute OIDs are exactly the three above, the only unsigned attribute is signature-time-stamp, `/M` present, byte range covers the whole file, final PDF starts with the original bytes, two pages.
- pdfsign's verifier accepts the ECDSA seal: signature valid, trusted, timestamp valid and trusted.
- `qpdf --check` passes. `pdfsig` reports "ETSI.CAdES.detached", "Total document signed", "Signature is Valid".
- `verify/` does not inspect the SubFilter, so it accepts both. The rc.1 compatibility fixture (`testdata/compat/v0.1.0-rc.1`) uses the old SubFilter and still verifies.
- EU DSS (below).

## EU DSS validation

`make dss` (and the weekly `dss` workflow, also runnable by hand) builds the European Commission's DSS demonstration webapp 6.5.1 from its tagged source (`esig/dss-demonstrations`, commit `3c79488`) and validates two seals through its REST API: the committed fixture and a fresh `examples/e2e` run. The development seal and TSA roots are configured as trust anchors. DSS's default validation policy is used with one change: revocation data availability is a warning instead of a failure, because the development CAs publish no CRL or OCSP. A production CA does, and DSS then fetches it.

Result on 2026-11-29, both files:

- Signature format `PAdES-BASELINE-T`, indication `TOTAL_PASSED`.
- Signature timestamp `PASSED`. The best signature time is the TSA's `genTime`, so DSS uses the timestamp as proof of existence.
- Remaining warnings: no authority information access, revocation information access or revocation data in the development certificates.
- Qualification: not qualified, because the development CAs are not on an EU trusted list (expected; see [key-management.md](../key-management.md#seal-certificate)).

No change to the seal was needed. A modified byte in the signed range gives `TOTAL_FAILED` / `HASH_FAILURE`, so the check fails closed. Without trust anchors, DSS reports `INDETERMINATE` / `NO_CERTIFICATE_CHAIN_FOUND` and "key size unknown", which is what any verifier sees for a private CA it has not been given.

## Gap

Production seals with ECDSA P-256 ([ADR 0008](0008-one-kms-key.md)); the ECDSA path is verified cryptographically in tests, by pdfsig and by DSS. The RSA path is checked structurally, not cryptographically, by the tests.
