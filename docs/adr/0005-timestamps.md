---
title: "How Inkless checks an RFC 3161 timestamp"
description: "Design decision 0005: Inkless requests RFC 3161 timestamps with a nonce and checks the token, digest and certificate against a trusted timestamp authority."
---

# How Inkless checks a timestamp

Decision 0005 · Accepted 2026-11-28

Inkless needs to know that a timestamp belongs to the exact signature it sent. We chose `github.com/digitorus/timestamp`, an RFC 3161 library already used by pdfsign.

1. `internal/tsa` requests a token with certificates and sends a random value called a nonce.
2. It checks that both the nonce and the signature digest match the request.
3. The verifier checks the token signature, the digest (SHA-256, SHA-384 or SHA-512) and the certificate in the token. At `genTime` the certificate must lead to a trusted timestamp authority and allow `timeStamping`.

Tests use `devpki.TSAHandler` on the same machine.

## Choosing a provider

Operators set `INKLESS_TSA_URL`. Look for published terms, a commitment to availability and a certificate chain you can give to verifiers. Consider whether you need an EU qualified provider or a backup service. See [timestamp setup](../key-management.md#timestamp-authority).
