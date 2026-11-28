# ADR 0002: Target PAdES B-T, LT later

Status: accepted, date 2026-11-28

## Decision

Target PAdES baseline **B-T** for v0.1: a CMS signature over the whole file with ESS signing-certificate-v2 and an RFC 3161 signature timestamp. Evidence gets its own timestamp (`evidence.tsr`), so evidence time does not depend on the PDF's.

**B-LT** (embedding OCSP/CRL data in a DSS) is deferred. It depends on the seal certificate's issuer offering revocation services, and that issuer is not chosen yet (see ADR 0003). **B-LTA** is not supported by the library.

## Former gap

The first seal implementation used `/SubFilter /adbe.pkcs7.detached` and a `signing-time` attribute. Resolved in [ADR 0007](0007-strict-pades.md).
