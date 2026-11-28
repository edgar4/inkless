# Key management

For operators. This page covers the keys Inkless uses, initial setup, rotation, compromise handling and development keys.

## Keys

| Key | Where | Signs | Trusted by verifiers through |
|---|---|---|---|
| Key-list root | Offline file (`root.key`), never on the server | The key list | Its RFC 7638 thumbprint (`root.txt`), pinned with `-root` |
| Service key | AWS KMS, `ECC_NIST_P256`, `SIGN_VERIFY` | Evidence JWS (ES256) and the PDF seal | Its entry in the key list (evidence), and its certificate chaining to `seal-ca.pem` (seal) |
| TSA key | The timestamp authority | Timestamps | `tsa-ca.pem` |

One KMS key serves both seal and evidence ([ADR 0008](adr/0008-one-kms-key.md)). The key list is a JWS signed by the root. It lists every evidence key with `not_before`, `not_after`, status (`active`, `retired`, `compromised`) and `compromised_at` ([evidence-format.md](evidence-format.md#key-list-keyskeysjson-well-knowninklesskeysjson)). A key is valid at time `t` if `not_before <= t <= not_after` and `t < compromised_at`, where the bounds are set. Verifiers use the trusted timestamp time.

## Initial setup

```bash
inkless keys root -out root.key                       # prints the root thumbprint
inkless keys add -root root.key -list keys.json -kid service-2026-1 -kms "$KMS_KEY_ID"
inkless keys csr -kms "$KMS_KEY_ID" -cn "Example Signing Service" > seal.csr
# have a CA issue a document-signing certificate for seal.csr -> chain.pem (leaf first)
inkless keys publish -list keys.json -chain chain.pem -seal-ca seal-ca.pem -tsa-ca tsa-ca.pem
inkless keys trust -out trust/
```

- `keys root` writes a new P-256 key with mode 0600 and refuses to overwrite an existing file. Keep it offline and backed up. Anyone holding it can publish a key list that verifiers trust.
- `keys add` and `keys csr` need AWS credentials with `kms:GetPublicKey`, and `keys csr` also needs `kms:Sign`. They do not touch the database.
- `keys publish` stores the key list, seal chain and trust anchors in the database. `serve` reads them at start. It refuses to start if the seal certificate or a currently valid key-list entry does not match `INKLESS_KMS_KEY`.
- `keys trust` exports `root.txt`, `keys.json`, `seal-ca.pem` and `tsa-ca.pem` for verifiers. Distribute `root.txt` through a channel you control, separately from the packages. The service also serves the key list at `/.well-known/inkless/keys.json`.

## Rotation

```bash
inkless keys add -root root.key -list keys.json -kid service-2026-2 -kms "$NEW_KMS_KEY_ID" -overlap 24h
inkless keys csr -kms "$NEW_KMS_KEY_ID" -cn "Example Signing Service" > seal.csr
# CA issues chain.pem for the new key
inkless keys publish -list keys.json -chain chain.pem
# restart serve with INKLESS_KMS_KEY=$NEW_KMS_KEY_ID within the overlap
```

`keys add` marks the previously active keys `retired`, with `not_after` set to now plus the overlap (default 24 hours), and adds the new key as `active`. The old keys stay listed, so packages they signed keep verifying with the new list. Restart all instances with the new key before the overlap ends; evidence signed by the old key after `not_after` fails verification. Disable the old KMS key once no instance uses it, but do not delete it until you no longer need its public key, which the key list already holds.

## Compromise

```bash
inkless keys compromise -root root.key -list keys.json -kid service-2026-1 -at 2026-11-20T08:00:00Z
inkless keys publish -list keys.json
```

Set `-at` to the earliest time the key may have been misused (default: now). Then rotate to a new key as above, revoke the seal certificate at the CA, and give verifiers the new `keys.json`. Verifiers take the newest list signed by the pinned root, whether embedded or supplied with `-keys`. So a package that embeds an older list still sees the marking.

Effect on verification:

- Evidence timestamped before `compromised_at` still passes.
- Evidence timestamped at or after it fails.
- Evidence signed by the compromised key without a trusted timestamp is `indeterminate`.

If the root key is compromised, create a new root and key list, and distribute the new thumbprint to every verifier. Lists signed by the old root can no longer be trusted.

## Development keys

In development mode, `serve` generates a synthetic root, one P-256 key for seal and evidence (as in production), a seal CA and certificate, and a test TSA on first start, and stores them in the database. They are refused for any non-local public URL. `inkless keys trust` exports their trust data like production keys.
