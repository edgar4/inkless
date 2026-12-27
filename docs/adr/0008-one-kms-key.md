---
title: "Why one service key signs both files"
description: "Design decision 0008: one ECDSA P-256 service key signs the evidence and seals the PDF, while the key-list root stays separate and offline."
---

# Why one service key signs both files

Decision 0008 · Accepted 2026-11-28

This replaces the seal key in [decision 0003](0003-key-types.md). [Decision 0011](0011-key-providers.md) later added providers beyond AWS.

The evidence format already requires P-256 for ES256 signatures. PDF readers can also check P-256 seals. Sharing one service key means the operator only needs to configure one provider key. The root that signs the list of trusted keys stays separate and offline.

Our first deployment used an AWS KMS `ECC_NIST_P256` key with `SIGN_VERIFY`. The PDF uses ECDSA with SHA-256 in CAdES. The development keys in `internal/devpki` also use P-256.

## What this means for operators

Choose a certificate authority that issues P-256 certificates. An RSA-only issuer won't work, and Inkless refuses an AWS KMS key of any other type.

If someone obtains the key, both files are at risk. [Mark the key ID as compromised](../key-management.md#compromise), revoke its certificate and move to a new key.
