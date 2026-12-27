---
title: "How the PDF seal meets PAdES baseline B-T"
description: "Design decision 0007: how Inkless creates an ETSI.CAdES.detached seal with a signature timestamp, and how the EU DSS validator confirms PAdES baseline B-T."
---

# How the PDF seal meets PAdES baseline B-T

Decision 0007 · Accepted 2026-11-28

The PDF library first put `signing-time` in the signature and fixed the signature format to a value outside the profile we needed. Until v0.5.0 we kept its PDF layout code and rewrote the signature ourselves in `internal/seal/cades.go`. pdfsign v1.0.1 can write this profile itself, so that code is gone and the library produces the whole seal.

## How Inkless creates the seal

1. pdfsign reserves space for the signature and timestamp. It adds the summary, signature field, DocMDP permissions and cross-reference table in one update.
2. With `SubFilterETSICAdESDetached`, it writes `/SubFilter /ETSI.CAdES.detached` and the claimed time in `/M`.
3. It signs every byte outside `/Contents` with the configured key: once, or again with more room if the timestamp token is larger than the space it reserved. The signed CMS attributes are content-type, message-digest and ESS signing-certificate-v2.
4. It obtains an RFC 3161 token for the signature value from the configured authority and adds it as the unsigned `signature-time-stamp` attribute.

Production seals with ECDSA [P-256](0008-one-kms-key.md) and SHA-256.

pdfsign finds the place for the byte range by its placeholder text, so Inkless rejects a PDF that already contains that text and escapes it in the summary.

## Checks

The seal tests check both layouts. The example must have two pages, start with the original bytes and cover the entire file. It must include `/M`, exactly one new format marker, no old marker and only the attributes listed above.

pdfsign verifies the ECDSA signature and timestamp. `qpdf --check` passes and `pdfsig` reports a valid signature over the whole document. The Inkless verifier accepts both format markers so `testdata/compat/v0.1.0-rc.1` still verifies.

## EU DSS validation

Run `make dss` or the weekly `dss` workflow to check a saved package and a fresh `examples/e2e` run against the European Commission's DSS demonstration app. The original run built version 6.5.1 from `esig/dss-demonstrations` commit `3c79488` and used its REST API.

The test trusts the development seal and timestamp roots. The test issuers publish no revocation records, so the only policy change treats unavailable revocation data as a warning. A production issuer can publish records for DSS to fetch.

### Results on 2026-11-29

Both files returned `PAdES-BASELINE-T` and `TOTAL_PASSED`. The timestamp returned `PASSED`. DSS used the authority's `genTime` as the best signature time. It warned about missing issuer and revocation information. The test issuers aren't on EU trusted lists, so these seals have no qualified status. See [certificate choices](../key-management.md#seal-certificate).

Changing a signed byte produced `TOTAL_FAILED` and `HASH_FAILURE`. Removing the trusted roots produced `INDETERMINATE`, `NO_CERTIFICATE_CHAIN_FOUND` and “key size unknown”.

### Results on 2026-12-25

With pdfsign writing the signature, a fresh `examples/e2e` seal and the saved package both returned `PAdES-BASELINE-T` and `TOTAL_PASSED`, with the timestamp `PASSED`.
