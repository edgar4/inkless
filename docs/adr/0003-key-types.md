---
title: "Why the first design used two signing keys"
description: "Design decision 0003 (historical): the first design sealed PDFs with an RSA key and signed evidence with a P-256 key. Decision 0008 replaced it."
---

# Why the first design used two signing keys

Decision 0003 · Accepted 2026-11-28

**Historical decision.** [Decision 0008](0008-one-kms-key.md) replaced the RSA seal key with P-256. For a new installation, follow [the production guide](../production.md).

We originally chose RSA for compatibility with PDF readers and P-256 for the smaller signatures required by the evidence format.

| Key | Type | Algorithm | Why |
|---|---|---|---|
| PDF seal | RSA 3072 | RSASSA-PKCS1-v1_5 with SHA-256 | Many PDF readers and certificate issuers supported RSA. |
| Evidence signing | EC P-256 | ES256 (JWS) | Required by the evidence format. Small signatures. |
| Key-list root (offline) | EC P-256 | ES256 | The same library could sign the list. Verifiers could check the root using its RFC 7638 thumbprint. |

## What the choices allowed

Both AWS KMS (`RSA_3072` with `RSASSA_PKCS1_V1_5_SHA_256` and `ECC_NIST_P256`) and GCP KMS (`RSA_SIGN_PKCS1_3072_SHA256` and `EC_SIGN_P256_SHA256`) supported those choices. Go's `crypto.Signer` let us postpone picking a provider.

Test keys followed the original design, with P-256 for the test certificate authorities. Readers could also handle a P-256 seal. That let us reconsider RSA when choosing a certificate issuer. Verifiers still need the issuer's root through `-seal-ca`, whether the issuer is private or trusted by Adobe.
