---
title: "How a verifier knows which keys to trust"
description: "Design decision 0004: evidence is canonical JSON with a detached JWS, and a key list signed by an offline root tells verifiers which keys to trust."
---

# How a verifier knows which keys to trust

Decision 0004 · Accepted 2026-11-28

A ZIP can carry its own key list. To know who signed that list, the verifier needs one value from a separate source. We chose the root key's RFC 7638 SHA-256 thumbprint in base64url because it's short enough to compare across channels and pass to the command line.

## How the files fit together

- `github.com/gowebpki/jcs` gives `evidence.json`, `manifest.json` and the key-list payload a consistent byte layout (RFC 8785). The verifier rejects evidence stored in a different layout.
- `github.com/go-jose/go-jose/v4` writes `evidence.jws` as a detached compact signature. The `kid` field identifies the key. Inkless accepts only ES256. This library supports detached signatures and RFC 7638 without cgo. Its `cryptosigner.Opaque` adapter accepts any `crypto.Signer`.
- The key list uses flattened JWS JSON. The protected header holds the root public key (`jwk`) and the payload contains the `inkless-keys/1` list.

## When a key changes

Each list must verify against the trusted root when one is supplied. Inkless uses the latest `issued_at`. A newer list can flag a compromised key even if the package still has the old list.

Get updates from `/.well-known/inkless/keys.json` or `inkless keys trust` and pass them with `-keys`. The verifier stays offline. See [key management](../key-management.md).
