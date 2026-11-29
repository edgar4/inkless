# Key management

For operators. This page covers the keys Inkless uses, initial setup, choosing a timestamp authority and a seal certificate, rotation, compromise handling and development keys.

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

## Timestamp authority

`INKLESS_TSA_URL` takes any RFC 3161 service over https. Inkless requests SHA-256 imprints with a nonce and the TSA certificate, and checks both in the response. No provider-specific code is involved, so switching TSA is a configuration change plus a new `tsa-ca.pem` for verifiers (`keys publish -tsa-ca`, then `keys trust`). Packages timestamped by the old TSA keep verifying as long as verifiers keep its anchor too.

Choosing one:

- **EU hosting: use an EU qualified time-stamp service.** A qualified electronic time stamp (eIDAS Article 42) carries a legal presumption of the accuracy of its time in every EU member state. Qualified providers are listed on the EU trusted lists; search the [EU Trust Services Dashboard](https://eidas.ec.europa.eu/efda/trust-services/browse/eidas/tls) for "qualified time stamp". EU DSS reports their timestamps as qualified when validating against the EU trusted lists.
- **Elsewhere,** a commercial or public RFC 3161 service whose root certificate verifiers can obtain is enough for the technical guarantees in the [threat model](threat-model.md).
- Free public TSAs are fine for testing but give no availability or accuracy commitment.

What to check with a provider: RFC 3161 over https, SHA-256, an availability commitment (sealing waits and retries with backoff while the TSA is down, so no evidence is lost), the root certificate to publish as `tsa-ca.pem`, and authentication. Services that use HTTP basic authentication take the credentials in the URL (`https://user:password@tsa.example.test/`); treat `INKLESS_TSA_URL` as a secret in that case. Client-certificate authentication is not supported.

## Seal certificate

The seal key is the KMS key; the certificate in `chain.pem` names who sealed the PDF. Which CA issues it decides what verifiers see. Inkless verification (`inkless verify -seal-ca`) works the same with all three; the difference is for PDF readers and EU validators. The choice is the operator's.

| Option | PDF readers (Adobe Acrobat) | EU DSS against EU trusted lists | Cost and effort |
|---|---|---|---|
| Private CA (your own, or a managed private CA) | Signature valid, signer identity unknown until each user trusts your CA | Cryptographically valid; trust `INDETERMINATE` (no chain to a trusted list) | Low. You publish `seal-ca.pem` to verifiers. |
| Adobe Approved Trust List (AATL) document-signing certificate | Valid and trusted out of the box | As private CA, unless the CA is also an EU qualified provider | Yearly fee. The CA must accept a key it did not generate: AATL requires a FIPS 140-2 level 2 or higher device, and AWS KMS is FIPS 140-3 level 3 validated, but many AATL CAs only issue to their own tokens or cloud signing services. |
| EU qualified certificate for electronic seals (eIDAS Article 38), from a qualified trust service provider | Valid and trusted where the provider is also on AATL (common) | Passes; qualification "advanced electronic seal supported by a qualified certificate" (AdESeal/QC) | Yearly fee and organisation identity checks. A *qualified* electronic seal (QESeal) additionally needs the key in a qualified signature creation device; AWS KMS is not one, so with KMS the result is AdESeal/QC. |

The certificate is issued to an organisation (the operator), never to a signer: the seal says that the operator's service sealed the document, and the evidence package says who signed what. Check that the CA issues ECDSA P-256 certificates, with the digitalSignature or contentCommitment key usage, which `serve` and `verify` require. For any CA, `inkless keys csr` produces the request from the KMS key without exporting it.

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
