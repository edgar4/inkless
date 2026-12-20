# Production setup

For operators. This page goes from nothing to a running production server and says where to get each prerequisite. [operations.md](operations.md) and [key-management.md](key-management.md) explain the choices behind each step.

## What you need

| Item | Where it comes from | Cost |
|---|---|---|
| A domain and a host that runs Docker | Any provider | |
| Signing key | [OpenBao or Vault, AWS KMS, or a key file](#1-signing-key) | Free (self-hosted OpenBao, file) or about 1 USD per KMS key per month plus requests |
| An offline machine for the root key | A laptop or HSM you control | |
| Seal certificate | [Your own CA](#3-seal-certificate) or a commercial or EU qualified CA | Free (private) to a yearly fee |
| Timestamp authority (TSA) | [A provider with https](#4-timestamp-authority) | Free for testing, contract for production |
| SMTP relay and DNS records | [A mail provider](#5-smtp-and-dns) | Usually per message |
| PostgreSQL or MySQL (optional) | [Self-hosted or managed](#6-database-and-document-storage) | SQLite is enough for one instance |

Install the `inkless` binary on your admin machine and the offline machine ([download a release](https://github.com/edgar4/inkless/releases)). The admin machine needs access to the signing key for `keys csr`. The root key stays on the offline machine.

No commercial service is required: OpenBao, a private CA, a public TSA such as DFN, your own SMTP server, and SQLite or PostgreSQL cover every item.

## 1. Signing key

One P-256 key seals PDFs and signs evidence ([ADR 0008](adr/0008-one-kms-key.md)). `INKLESS_SIGNING_KEY` names it by URL; pick one provider ([key-management.md](key-management.md#key-providers) has the details):

| Provider | `INKLESS_SIGNING_KEY` | Key can be copied off the host |
|---|---|---|
| OpenBao or Vault Transit, self-hosted | `transit://bao.internal:8200/transit/seal` | No |
| AWS KMS | `awskms:alias/inkless-2026-1` | No |
| Key file | `file:/run/secrets/seal.key` | Yes |

OpenBao (`vault` takes the same commands):

```bash
bao secrets enable transit
bao write -f transit/keys/seal type=ecdsa-p256
bao policy write inkless - <<'EOF'
path "transit/keys/seal" { capabilities = ["read"] }
path "transit/sign/seal" { capabilities = ["update"] }
EOF
bao token create -policy=inkless -period=24h -orphan
```

`serve` reads the token from `VAULT_TOKEN`, or from `?token_file=PATH` written and renewed by an OpenBao agent. Add `&ca_file=PATH` if the server's certificate is from a private CA.

AWS KMS:

```bash
aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY \
  --description "Inkless seal and evidence" --query KeyMetadata.Arn --output text
aws kms create-alias --alias-name alias/inkless-2026-1 --target-key-id "$KMS_KEY_ARN"
```

Attach this policy to the identity that runs `serve` and to the admin identity:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["kms:Sign", "kms:GetPublicKey"],
    "Resource": "arn:aws:kms:REGION:ACCOUNT:key/KEY_ID"
  }]
}
```

Credentials come from the AWS SDK default chain: `AWS_REGION`, `AWS_PROFILE`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, or an instance or task role. Prefer a role on the server.

Key file:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out seal.key
```

Anyone who can read the file, the host's backups or its secrets store can copy the key, and nothing logs its use. Back it up offline like the root key.

Below, `KEY` is your `INKLESS_SIGNING_KEY`.

## 2. Root key and key list

On the admin machine, export the public key. A certificate request carries it, so this works for every provider:

```bash
inkless keys csr -key "$KEY" -cn "Example Signing Service" > seal.csr
openssl req -in seal.csr -pubkey -noout -out service-2026-1.pem
```

Carry `service-2026-1.pem` to the offline machine and run:

```bash
inkless keys root -out root.key        # prints the root thumbprint, published to verifiers as root.txt
inkless keys add -root root.key -list keys.json -kid service-2026-1 -public service-2026-1.pem
```

Back up `root.key` offline and never copy it elsewhere. Carry the signed `keys.json` back. On a machine with both the root key and access to the signing key, `keys add -key "$KEY"` does the same in one step.

## 3. Seal certificate

Send `seal.csr` from step 2 to a CA. For trust in Adobe Acrobat or EU validators, use an AATL or EU qualified CA ([key-management.md](key-management.md#seal-certificate)): it returns the certificate chain and names its root, which is your `seal-ca.pem`. Build `chain.pem` leaf first.

For a private CA, openssl is enough. Keep `seal-ca.key` offline like the root key:

```bash
openssl ecparam -name prime256v1 -genkey -noout -out seal-ca.key
openssl req -x509 -new -key seal-ca.key -sha256 -days 3650 -subj "/O=Example Org/CN=Example Seal CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out seal-ca.pem
cat > seal.ext <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,nonRepudiation
extendedKeyUsage=1.3.6.1.5.5.7.3.36
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
openssl x509 -req -in seal.csr -CA seal-ca.pem -CAkey seal-ca.key -CAcreateserial -sha256 -days 825 \
  -extfile seal.ext -out seal.pem
cat seal.pem seal-ca.pem > chain.pem
openssl verify -CAfile seal-ca.pem seal.pem
```

Any CA must issue an ECDSA P-256 certificate with key usage digitalSignature or nonRepudiation. If it sets extended key usages, one must be documentSigning (`1.3.6.1.5.5.7.3.36`) or anyExtendedKeyUsage. Renew before `-days` runs out: `serve` needs a valid certificate, while old packages keep verifying at their timestamp.

## 4. Timestamp authority

`INKLESS_TSA_URL` must be an https RFC 3161 endpoint. Endpoints that answered Inkless's TSA client over https on 2026-11-29:

| URL | Root for `tsa-ca.pem` | Use |
|---|---|---|
| `https://timestamp.sectigo.com` | USERTrust RSA Certification Authority (in OS trust stores) | Free, no availability commitment |
| `https://zeitstempel.dfn.de` | DFN-Verein Community Root CA 2022 | German research network; check its terms |
| `https://freetsa.org/tsr` | Self-signed `www.freetsa.org` | Testing only |

`timestamp.digicert.com`, `timestamp.globalsign.com` and `timestamp.identrust.com` answer over http only, which production refuses. For production, contract a provider with an availability commitment; in the EU, an EU qualified time-stamp service ([key-management.md](key-management.md#timestamp-authority)).

To find the root to publish, request a token and list its certificates. The last issuer is the root:

```bash
echo probe > probe.txt
openssl ts -query -data probe.txt -sha256 -cert -out q.tsq
curl -sS -H 'Content-Type: application/timestamp-query' --data-binary @q.tsq -o r.tsr "$INKLESS_TSA_URL"
openssl ts -reply -in r.tsr -token_out -out token.der
openssl pkcs7 -inform DER -in token.der -print_certs -noout
```

Download that root from the provider, or export it from your OS trust store, as `tsa-ca.pem`, and check it:

```bash
openssl ts -verify -in r.tsr -queryfile q.tsq -CAfile tsa-ca.pem
```

## 5. SMTP and DNS

Use any provider with SMTP over STARTTLS (port 587) or implicit TLS (465), such as Amazon SES, Postmark, Mailgun or SendGrid. With Amazon SES:

1. Verify the sending domain in SES and add the three DKIM CNAME records it shows.
2. Request production access. In the SES sandbox, mail reaches only verified addresses.
3. Create SMTP credentials in SES. They differ from IAM access keys.

```bash
INKLESS_SMTP_URL="smtp://$SMTP_USER:$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$SMTP_PASSWORD")@email-smtp.eu-central-1.amazonaws.com:587?from=sign@example.test"
```

URL-encode the password, as above, and the user if it has special characters: SES passwords contain `+` and `/`. Without `from=`, mail comes from `inkless@<public host>`. Signers cannot finish without their code, so keep the from domain deliverable:

- **SPF**: a TXT record on the from domain (or the provider's custom MAIL FROM domain) including the provider, for example `v=spf1 include:amazonses.com ~all`.
- **DKIM**: the records the provider gives you.
- **DMARC**: a TXT record at `_dmarc.<from domain>`, for example `v=DMARC1; p=none; rua=mailto:dmarc@example.test`. Move to `p=quarantine` once reports show SPF and DKIM passing.

## 6. Database and document storage

SQLite and documents on local disk are the defaults and suit a single instance. For several instances, use PostgreSQL or MySQL and S3. Migrations run on start under a lock, so the user needs rights to create tables in its database.

PostgreSQL:

```sql
CREATE ROLE inkless LOGIN PASSWORD 'change-me';
CREATE DATABASE inkless OWNER inkless;
```

`INKLESS_DATABASE_URL=postgres://inkless:PASSWORD@db.example.test:5432/inkless?sslmode=verify-full`

MySQL:

```sql
CREATE DATABASE inkless;
CREATE USER 'inkless'@'%' IDENTIFIED BY 'change-me';
GRANT ALL ON inkless.* TO 'inkless'@'%';
```

`INKLESS_DATABASE_URL=mysql://inkless:PASSWORD@db.example.test:3306/inkless`

S3 (`INKLESS_BLOB_URL=s3://bucket/prefix?region=eu-central-1`) needs this policy. Without `s3:ListBucket`, S3 answers 403 instead of 404 for a missing object. `s3:DeleteObject` is needed only by `inkless blobs gc`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::bucket/prefix/*"},
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::bucket"}
  ]
}
```

Back up the database and the blob store together ([operations.md](operations.md#document-storage)).

## 7. Run

A single host with Caddy for TLS and PostgreSQL. Point the domain's DNS at the host and open ports 80 and 443. Put the public files from steps 2 to 4 (`keys.json`, `chain.pem`, `seal-ca.pem`, `tsa-ca.pem`) in `keys/`, world-readable: the container runs as UID 65532.

`compose.yaml`:

```yaml
services:
  inkless:
    image: ghcr.io/edgar4/inkless:v0.2.0
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      INKLESS_PUBLIC_URL: https://${DOMAIN:?}
      INKLESS_SIGNING_KEY: ${INKLESS_SIGNING_KEY:?}
      VAULT_TOKEN: ${VAULT_TOKEN:-}
      INKLESS_SMTP_URL: ${INKLESS_SMTP_URL:?}
      INKLESS_TSA_URL: ${INKLESS_TSA_URL:?}
      INKLESS_DATABASE_URL: postgres://inkless:${POSTGRES_PASSWORD:?}@postgres:5432/inkless?sslmode=disable
      INKLESS_TRUST_PROXY: "true"
      AWS_REGION: ${AWS_REGION:-}
      AWS_ACCESS_KEY_ID: ${AWS_ACCESS_KEY_ID:-}
      AWS_SECRET_ACCESS_KEY: ${AWS_SECRET_ACCESS_KEY:-}
    volumes:
      - data:/data
      - ./keys:/keys:ro
    depends_on:
      postgres:
        condition: service_healthy

  postgres:
    image: postgres:17
    restart: unless-stopped
    environment:
      POSTGRES_USER: inkless
      POSTGRES_DB: inkless
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?}
    volumes:
      - pg:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "inkless"]
      interval: 2s
      retries: 30

  caddy:
    image: caddy:2
    restart: unless-stopped
    ports: ["80:80", "443:443"]
    environment:
      DOMAIN: ${DOMAIN:?}
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy:/data
    depends_on: [inkless]

volumes:
  data:
  pg:
  caddy:
```

`Caddyfile`. Caddy gets the TLS certificate itself and replaces `X-Forwarded-For` with the client address:

```
{$DOMAIN} {
	reverse_proxy inkless:8080
}
```

`.env`, readable only by the operator. `VAULT_TOKEN` is for a `transit://` key. The AWS variables are for an `awskms:` key or S3; leave the access keys empty on a host with an instance role, and all three empty without AWS:

```bash
DOMAIN=sign.example.test
INKLESS_SIGNING_KEY=transit://bao.internal:8200/transit/seal
VAULT_TOKEN=...
INKLESS_SMTP_URL=smtp://...
INKLESS_TSA_URL=https://...
POSTGRES_PASSWORD=...
AWS_REGION=
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
```

For a key file, set `INKLESS_SIGNING_KEY=file:/run/secrets/seal.key`, add `- ./seal.key:/run/secrets/seal.key:ro` under the `inkless` volumes, and make the file readable by the container user only: `sudo chown 65532 seal.key && sudo chmod 400 seal.key`.

Publish the keys, create an application, start, and export the trust data:

```bash
docker compose run --rm inkless keys publish -list /keys/keys.json -chain /keys/chain.pem \
  -seal-ca /keys/seal-ca.pem -tsa-ca /keys/tsa-ca.pem
docker compose run --rm inkless apps create -name "My App" -origin https://app.example.test \
  -webhook-url https://app.example.test/hooks
docker compose up -d
mkdir trust && docker compose run --rm --user "$(id -u):$(id -g)" -v "$PWD/trust:/trust" inkless keys trust -out /trust
```

`apps create` prints the API key and webhook secret once. `serve` refuses to start, with the reason in `docker compose logs inkless`, if a variable is missing, the URLs are not https, or the published certificate or key list does not match the signing key. Publish `trust/root.txt` through a channel you control, separately from the service, and give verifiers `trust/` ([verification.md](verification.md)).

Pin the image by digest and check its signature before upgrading ([operations.md](operations.md#docker)).

## Checklist

1. Signing key created in OpenBao, Vault or AWS KMS with access for the server and admin, or as a file.
2. `keys csr` and the public key exported; `keys root` on the offline machine; root key backed up; `keys add`.
3. Certificate issued for `seal.csr`; `chain.pem` and `seal-ca.pem` built.
4. TSA chosen; `tsa-ca.pem` checked with `openssl ts -verify`.
5. SMTP credentials; SPF, DKIM and DMARC published; out of any sandbox.
6. Database and, if used, S3 bucket and policy.
7. DNS points at the host; `compose.yaml`, `Caddyfile`, `.env` and `keys/` in place.
8. `keys publish`, `apps create`, `docker compose up -d`, `https://<domain>/healthz` returns `ok`.
9. `keys trust` exported and `root.txt` published elsewhere.
10. A test request signed end to end, and both artifacts pass `inkless verify` with the published trust data.
