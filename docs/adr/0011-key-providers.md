---
title: "How Inkless chooses a signing key provider"
description: "Design decision 0011: a key URL selects AWS KMS, OpenBao or Vault Transit, or a key file as the signing key provider. All use ECDSA P-256."
---

# How Inkless chooses a signing key provider

Decision 0011 · Accepted 2026-11-30

This updates [decision 0008](0008-one-kms-key.md) and [decision 0010](0010-configuration.md). We wanted operators to run Inkless without an AWS account. The signing code already accepted `crypto.Signer`, so the evidence format and verifier could stay the same.

## Choose by URL

Set `INKLESS_SIGNING_KEY` to a key URL. Pass the same URL to `inkless keys add` and `keys csr` with `-key`. The prefix selects a provider registered with `signer.RegisterKeyProvider`. All use ECDSA P-256.

| Scheme | Key held in | Key extractable from the host | Use and audit trail |
|---|---|---|---|
| `awskms:KEY` | AWS KMS | No | IAM `kms:Sign`; CloudTrail |
| `transit://HOST/MOUNT/KEY` | OpenBao or HashiCorp Vault Transit (`ecdsa-p256`) | No | Token policy on `MOUNT/sign/KEY`; the server's audit device |
| `file:PATH` | A PKCS#8 PEM file | Yes | File permissions; none |

## Trade-offs

OpenBao and Vault keep the key off the Inkless host and can log each use. Like KMS, they need to be reachable when Inkless seals a document. Inkless retries if the provider is down.

The Transit provider calls the HTTP API directly. It accepts `transit+http://` only on loopback. It keeps the key version it saw at startup. After a [rotation](../key-management.md#rotation), run `keys add`, obtain a new certificate, publish the keys and restart the server.

A file is simpler to run. Anyone who can copy it can sign without an audit trail. Restrict its mount to the service, keep it out of the database and image, and report any compromise in the key list.

We left out PKCS#11 because it requires cgo, which the static build and container exclude.

## Upgrading from v0.1.0

Set `INKLESS_SIGNING_KEY=awskms:<key id>`. Remove `INKLESS_KMS_KEY` or the server will refuse to start.
