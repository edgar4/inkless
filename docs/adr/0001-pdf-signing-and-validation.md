---
title: "How Inkless signs a PDF and checks the result"
description: "Design decision 0001: Inkless appends the signing summary and seal to the PDF in one update and checks the seal with its own verifier."
---

# How Inkless signs a PDF and checks the result

Decision 0001 · Accepted 2026-11-28

We wanted the finished file to start with every byte the signer saw. The `sign.SignWithData` function in `github.com/digitorus/pdfsign` lets us append the summary and seal in one update. It accepts a Go `crypto.Signer`, so the private key can stay with a key provider.

## Why Inkless checks the seal separately

The verifier we evaluated could trust a different certificate in the same signature, used one set of roots for both the seal and the timestamp, and could miss bytes added after signing.

Inkless checks the signer's own certificate, keeps the two sets of trusted roots separate and checks coverage to the end of the file. The original implementation used `digitorus/pdf`, `digitorus/pkcs7`, `digitorus/timestamp` and `crypto/x509`. Today the verifier locates signatures directly by byte range. Upload checks still use `digitorus/pdf` for page counts and encryption. We didn't need pdfcpu.

## Version pin

Our first integration used Go 1.26, so we started with `v1.0.0-rc1`. After Inkless v0.1.0-rc.3, we moved to Go 1.27 and pdfsign `v1.0.0` to meet the library and pkcs7 requirements.

The new library recommends its builder API. We kept `sign.SignWithData` because it lets us add the summary before signing. [Decision 0007](0007-strict-pades.md) explains how the signature meets the PDF standard.

## How we check upgrades

Run the seal tests and verify the saved sample package with each upgrade. `internal/seal/seal_test.go` compares the results with pdfsign's verifier. Set `INKLESS_EXTERNAL_VALIDATORS=1` to include qpdf and Poppler's `pdfsig`.
