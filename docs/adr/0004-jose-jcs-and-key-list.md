# ADR 0004: go-jose, gowebpki/jcs and a thumbprint-pinned key list

Status: accepted, date 2026-11-28

## Decision

- **JWS:** `github.com/go-jose/go-jose/v4`. `evidence.jws` is a detached compact ES256 JWS with `kid`. Keys are wrapped with `cryptosigner.Opaque`, so any `crypto.Signer` (a KMS key) works. Verification accepts ES256 only.
- **Canonicalisation:** `github.com/gowebpki/jcs` (RFC 8785). `evidence.json`, `manifest.json` and the key-list payload are stored canonical. The verifier rejects non-canonical `evidence.json`.
- **Key list:** a flattened JWS JSON document. Its payload is the canonical `inkless-keys/1` list, and its protected header carries the root public key (`jwk`). Verifiers pin the root's RFC 7638 SHA-256 thumbprint (base64url). That is the only trust input for evidence keys.
- **Selection:** the verifier reads the list embedded in the package plus any lists the user supplies, requires each to verify and (when a root is pinned) to be signed by it, and uses the one with the latest `issued_at`. A newer list that marks a key compromised therefore overrides the list embedded at signing time.

## Why

- go-jose is the maintained JOSE library in the Go ecosystem, supports detached payloads and RFC 7638, and has no cgo.
- Pinning a thumbprint instead of shipping a root public key keeps the CLI flag short and makes it easy to compare across channels.

## Follow-up

Root key handling, rotation and compromise marking are in [key-management.md](../key-management.md). Verifiers obtain newer lists from `/.well-known/inkless/keys.json` or `inkless keys trust` and pass them with `-keys`; the verifier never fetches them itself.
