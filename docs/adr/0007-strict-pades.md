# How the PDF seal meets PAdES baseline B-T

Decision 0007 · Accepted 2026-11-28

The PDF library put `signing-time` in the signature and fixed the signature format to a value outside the profile we needed. We kept its PDF layout code and changed how the signature is written. That avoided maintaining a copy of about 1,500 lines and kept `go install ...@version` working without a `replace` directive.

## How Inkless creates the seal

1. pdfsign reserves space for the signature and timestamp. It adds the summary, signature field, DocMDP permissions and cross-reference table in one update. A placeholder signer and no TSA URL let pdfsign write `/M` while the real key signs just once.
2. `internal/seal/cades.go` changes `/SubFilter /adbe.pkcs7.detached` to `/SubFilter /ETSI.CAdES.detached`. They take up the same space, so file offsets stay valid.
3. Inkless signs every byte outside `/Contents`. The signed CMS attributes are content-type, message-digest and ESS signing-certificate-v2. The claimed time lives in `/M`.
4. `internal/tsa` obtains an RFC 3161 token for the signature value. Inkless adds it as the unsigned `signature-time-stamp` attribute.

The code accepts `crypto.Signer` with ECDSA P-256 or RSA PKCS#1 v1.5, both with SHA-256. [Production uses P-256](0008-one-kms-key.md).

## Checks

The seal tests check both layouts. The example must have two pages, start with the original bytes and cover the entire file. It must include `/M`, exactly one new format marker, no old marker and only the attributes listed above.

pdfsign verifies the ECDSA signature and timestamp. `qpdf --check` passes and `pdfsig` reports a valid signature over the whole document. The RSA tests only check structure. The Inkless verifier accepts both format markers so `testdata/compat/v0.1.0-rc.1` still verifies.

## EU DSS validation

Run `make dss` or the weekly `dss` workflow to check a saved package and a fresh `examples/e2e` run against the European Commission's DSS demonstration app. The original run built version 6.5.1 from `esig/dss-demonstrations` commit `3c79488` and used its REST API.

The test trusts the development seal and timestamp roots. The test issuers publish no revocation records, so the only policy change treats unavailable revocation data as a warning. A production issuer can publish records for DSS to fetch.

### Results on 2026-11-29

Both files returned `PAdES-BASELINE-T` and `TOTAL_PASSED`. The timestamp returned `PASSED`. DSS used the authority's `genTime` as the best signature time. It warned about missing issuer and revocation information. The test issuers aren't on EU trusted lists, so these seals have no qualified status. See [certificate choices](../key-management.md#seal-certificate).

Changing a signed byte produced `TOTAL_FAILED` and `HASH_FAILURE`. Removing the trusted roots produced `INDETERMINATE`, `NO_CERTIFICATE_CHAIN_FOUND` and “key size unknown”.
