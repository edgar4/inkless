# ADR 0002: Target PAdES B-T, LT later

Status: accepted, date 2026-11-28

## Decision

Target PAdES baseline **B-T** for v0.1: a CMS signature over the whole file with ESS signing-certificate-v2 and an RFC 3161 signature timestamp. Evidence gets its own timestamp (`evidence.tsr`), so evidence time does not depend on the PDF's.

**B-LT** (embedding OCSP/CRL data in a DSS) is deferred. It depends on the seal certificate's issuer offering revocation services, and that issuer is not chosen yet (see ADR 0003). **B-LTA** is not supported by the library.

## Current gap

The seal produced in I0 has all B-T ingredients but uses `/SubFilter /adbe.pkcs7.detached` and includes `signing-time`. Strict PAdES validators (EU DSS) classify it as a PKCS#7 PDF signature, not PAdES baseline. Reader validity is unaffected: `pdfsig` reports it as valid.

Before v0.1.0, one of these must happen:

1. Contribute an upstream option to pdfsign for `ETSI.CAdES.detached` without `signing-time` (preferred). This is small: the SubFilter string is the same length and is fixed in `createSignaturePlaceholder`.
2. Otherwise, carry a minimal vendored patch, recorded in a new ADR.

Then validate a sealed fixture with EU DSS and record the result.
