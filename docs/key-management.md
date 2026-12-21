# Manage signing keys

For a new server, follow the [production setup](production.md). If a key might have leaked, go straight to [compromise](#compromise). For a planned replacement, see [rotation](#rotation).

## Keys

Three keys do different jobs. The offline root approves the service keys. The service signs documents and evidence. A separate timestamp authority (TSA) confirms when the signatures existed.

| Key | Where | Signs | Trusted by verifiers through |
|---|---|---|---|
| Key-list root | Offline file (`root.key`), never on the server | The key list | Its RFC 7638 thumbprint (`root.txt`), pinned with `-root` |
| Service key | A key provider: OpenBao or Vault Transit, AWS KMS, or a file; ECDSA P-256 | Evidence JWS (ES256) and the PDF seal | Its entry in the key list (evidence), and its certificate chaining to `seal-ca.pem` (seal) |
| TSA key | The timestamp authority | Timestamps | `tsa-ca.pem` |

The offline root signs a list of service keys. Each entry says when the key became valid (`not_before`), when it stopped (`not_after`) and when it may have been compromised (`compromised_at`). The verifier compares those dates with the trusted timestamp. See the [key list format](evidence-format.md#key-list-keyskeysjson-well-knowninklesskeysjson).

## Key providers

Use the same URL for `INKLESS_SIGNING_KEY` and the `-key` option of `keys add` and `keys csr`. Each example sets `KEY` to that URL. Choose one provider.

### OpenBao or HashiCorp Vault Transit

Use `transit://HOST[:PORT]/MOUNT/KEY` to keep the key on your own signing server. Enable its audit log to track use. For Vault, replace `bao` with `vault`.

```bash
bao secrets enable transit
bao write -f transit/keys/seal type=ecdsa-p256
bao policy write inkless - <<'EOF'
path "transit/keys/seal" { capabilities = ["read"] }
path "transit/sign/seal" { capabilities = ["update"] }
EOF
bao token create -policy=inkless -period=24h -orphan
KEY=transit://bao.internal:8200/transit/seal
```

Choose how Inkless gets its token.

- Set `VAULT_TOKEN` and arrange to renew a periodic token before it expires.
- Add `?token_file=/run/bao/token` to the URL. An OpenBao or Vault agent can manage that file. Inkless reads it again before each request.

For a private CA, add `ca_file=/etc/inkless/bao-ca.pem` to the query. Only loopback addresses can use `transit+http://`. Leave `auto_rotate_period` at 0. Inkless keeps the key version it saw at startup, so follow the [rotation steps](#rotation) to change versions.

### AWS KMS

Use `awskms:KEY` with a key ID, `alias/NAME` or key ARN. The [AWS SDK](operations.md#configuration) supplies credentials.

```bash
KEY_ID=$(aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --description inkless --query KeyMetadata.KeyId --output text)
aws kms create-alias --alias-name alias/inkless --target-key-id "$KEY_ID"
KEY=awskms:alias/inkless
```

`serve` and `keys csr` need `kms:Sign` and `kms:GetPublicKey` on the key, `keys add` only `kms:GetPublicKey`.

### Key file

Use `file:PATH` with a PKCS#8 PEM file. This needs no extra service. Anyone who can read the file, backups or secrets store can copy it, and there is no audit log.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out seal.key
KEY=file:/run/secrets/seal.key
```

Mount it as a secret readable only by the service (UID 65532 in the image), never in the image, the database or the blob store, and back it up offline like the root key.

## Initial setup

Follow the [offline setup steps](production.md#2-root-key-and-key-list) to keep the private root off the server.

1. Run `keys csr` where you can use the service key. This creates a request for the certificate issuer. Extract the public key for the offline machine.
2. Run `keys root` offline. It creates a P-256 key with permissions `0600` and won't overwrite an existing file. Back it up securely. Anyone with this key can approve new service keys.
3. Use `keys add -public` offline to sign the list. If the machine can reach the provider, `keys add -key "$KEY"` can read the public key directly. Neither operation needs the database.
4. Use `keys publish` to save the list, certificate chain and trusted roots in the database. Restart Inkless. It checks that a current list entry and the service certificate both match the key. It rejects expired certificates, CA certificates, unsuitable key usage and chains outside the published roots.
5. Run `inkless keys trust -out trust/`. Share `root.txt`, `keys.json`, `seal-ca.pem` and `tsa-ca.pem` with verifiers. Publish the root thumbprint separately from the packages. The current list is also at `/.well-known/inkless/keys.json`.

## Timestamp authority

Set `INKLESS_TSA_URL` to an HTTPS service that supports RFC 3161 and SHA-256. Inkless asks for the certificate and checks the returned digest and a random value sent with the request.

- **Availability matters.** Sealing waits and retries while the provider is down. Free services can work for testing. Ask about uptime and time accuracy before relying on one.
- **Get the root certificate.** Give it to verifiers as `tsa-ca.pem`. If you switch providers, update the URL, publish the new roots with `keys publish -tsa-ca` and export them with `keys trust`. Keep the old roots for older packages.
- **Check access requirements.** For HTTP Basic authentication, use `https://user:password@tsa.example.test/` and protect the URL as a secret. Inkless can't use a client certificate for this connection.
- **Check your requirements in the EU.** If you need a qualified timestamp, look up the service on the [EU Trust Services Dashboard](https://eidas.ec.europa.eu/efda/trust-services/browse/eidas/tls).

## Seal certificate

The certificate names the organization running Inkless. The events in the evidence package record what each signer did. A PDF reader may trust a different set of issuers from the one you give `inkless verify -seal-ca`.

| Who checks the file? | What to ask the issuer |
| --- | --- |
| Your own team | Can you distribute your private CA's `seal-ca.pem` to every verifier? Readers may show an unknown identity until they trust it. |
| People using Acrobat | Is the issuer on the Adobe Approved Trust List (AATL)? Will it accept your existing key or require its own hardware or cloud service? |
| People using EU validation tools | Is the provider qualified for electronic seals? Check the certificate and device requirements separately. A qualified certificate alone doesn't make a seal qualified. |

Before paying for a certificate, confirm the provider accepts your key storage and issues ECDSA P-256 certificates with `digitalSignature` or `contentCommitment` usage. Use `inkless keys csr` to request the certificate without exporting the private key. See the [certificate setup](production.md#3-seal-certificate) for extended usage requirements.

<a id="rotation"></a>

## Replace a signing key

Create the replacement key first. Set `NEW_KEY` to its URL. The example assumes you can read the public key from the machine that signs the list. Otherwise use the [offline public key method](production.md#2-root-key-and-key-list). Run the certificate and publishing commands on the admin machine.

```bash
inkless keys add -root root.key -list keys.json -kid service-2026-2 -key "$NEW_KEY" -overlap 24h
inkless keys csr -key "$NEW_KEY" -cn "Example Signing Service" > seal.csr
# CA issues chain.pem for the new key
inkless keys publish -list keys.json -chain chain.pem
# restart serve with INKLESS_SIGNING_KEY=$NEW_KEY within the overlap
```

The new key becomes `active`. Old keys stay on the list as `retired` so older packages still verify. Their `not_after` deadline defaults to 24 hours from the change. **Restart every instance with the new key before the deadline.** Later signatures from an old key fail verification.

With Transit, `bao write -f transit/keys/seal/rotate` creates a new version at the same URL. Both `keys add` and the restarted server pick up the latest version. With KMS, disable an old key once no servers use it. Keep it until you no longer need its public key. The signed list also holds a copy.

<a id="compromise"></a>

## If a key may have leaked

If the service key might have leaked, replace the example ID and time with the affected key and the earliest possible misuse. Without `-at`, Inkless uses the current time. Sign the list offline and publish it from the admin machine.

```bash
inkless keys compromise -root root.key -list keys.json -kid service-2026-1 -at 2026-11-20T08:00:00Z
inkless keys publish -list keys.json
```

[Replace the key](#rotation), ask the issuer to revoke the certificate and send the new `keys.json` to verifiers. They must pass it with `-keys`. The newest list signed by the trusted root takes precedence over an older list in the ZIP.

For the affected key, the timestamp determines the outcome.

- Evidence timestamped before `compromised_at` still passes.
- Evidence timestamped at or after it fails.
- Evidence signed by the compromised key without a trusted timestamp is `indeterminate`.

If the root key is compromised, create a new root and key list, and distribute the new thumbprint to every verifier. Lists signed by the old root can no longer be trusted.

## Development keys

On first start, the local server saves a test root, P-256 service key, seal certificate and issuer, and timestamp service keys in the database. Export their public files with `inkless keys trust`.

Inkless refuses test keys for a non-local public URL. Development mode also refuses a database with published production keys.
