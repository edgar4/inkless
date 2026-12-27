---
title: "PAdES baseline B-T and separate timestamps"
description: "Design decision 0002: the PDF seal uses PAdES baseline B-T, and the signing record has its own RFC 3161 timestamp."
---

# Why the PDF and evidence have separate timestamps

Decision 0002 · Accepted 2026-11-28

For v0.1 we chose PAdES baseline B-T. The seal covers the PDF with a CMS signature, an ESS signing-certificate-v2 attribute and an RFC 3161 timestamp. The signing record has its own timestamp (`evidence.tsr`), so you can check when it existed independently of the PDF.

## What this leaves out

B-LT would include records showing whether the certificate had been revoked (OCSP or CRL data in a DSS). We deferred that work because the certificate issuer had yet to be chosen. The library didn't support B-LTA.

Our first seal used `/SubFilter /adbe.pkcs7.detached` and included `signing-time`. [Decision 0007](0007-strict-pades.md) describes the fix.
