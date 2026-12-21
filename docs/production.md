# Set up a production server

This guide takes you from choosing a signing key to checking your first signed PDF. The example runs Inkless, PostgreSQL and Caddy on one host. Caddy handles HTTPS.

If you just want to try signing a document, [run the local demo](index.md#try-signing-a-lease). If your server already runs, see [settings and maintenance](operations.md).

## What you need

| Item | Where it comes from | Cost |
|---|---|---|
| A domain and a host that runs Docker | Any provider | |
| Signing key | [OpenBao or Vault, AWS KMS, or a key file](#1-signing-key) | Self-host it or pay for a managed key and signing requests |
| An offline machine for the root key | A laptop or HSM you control | |
| Seal certificate | [Your own certificate authority (CA)](#3-seal-certificate) or a commercial or EU qualified CA | Free (private) to a yearly fee |
| Timestamp authority (TSA) | [A provider with HTTPS](#4-timestamp-authority) | Free for testing, contract for production |
| SMTP relay and DNS records | [A mail provider](#5-smtp-and-dns) | Usually per message |
| PostgreSQL or MySQL (optional) | [Self-hosted or managed](#6-database-and-document-storage) | SQLite is enough for one instance |

[Download Inkless](https://github.com/edgar4/inkless/releases) on your admin machine and a separate offline machine. The admin machine needs access to the service key. Keep the root key on the offline machine.

You can host the key service, certificate authority, mail server and database yourself. For timestamps, check the provider's terms and availability before you rely on it.

## 1. Signing key

Choose **one** option below. Inkless uses [one P-256 key](adr/0008-one-kms-key.md) to seal PDFs and sign evidence. Check that your [certificate issuer](key-management.md#seal-certificate) accepts your provider before creating the key.

| Provider | `INKLESS_SIGNING_KEY` | Key can be copied off the host |
|---|---|---|
| OpenBao or Vault Transit, self-hosted | `transit://bao.internal:8200/transit/seal` | No |
| AWS KMS | `awskms:alias/inkless-2026-1` | No |
| Key file | `file:/run/secrets/seal.key` | Yes |

### OpenBao or Vault

For Vault, use `vault` in place of `bao`.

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

### AWS KMS

Save the key identifier returned by AWS before creating the alias.

```bash
KMS_KEY_ARN=$(aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY \
  --description "Inkless seal and evidence" --query KeyMetadata.Arn --output text)
aws kms create-alias --alias-name alias/inkless-2026-1 --target-key-id "$KMS_KEY_ARN"
```

Replace the sample resource with the key ARN. Give this policy to the server and admin identities.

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

The AWS SDK looks for credentials and region settings in `AWS_REGION`, `AWS_PROFILE`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, or an instance or task role. Prefer a role on the server.

### Key file

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out seal.key
```

Restrict who can read the file, backups and secrets store. Anyone who can read the key can copy it without leaving a signing log. Keep a backup offline.

## 2. Root key and key list

On the admin machine, set `KEY` to the URL from step 1. For a file, use its path on that machine. Create a certificate signing request (`seal.csr`) and extract the public key from it.

```bash
inkless keys csr -key "$KEY" -cn "Example Signing Service" > seal.csr
openssl req -in seal.csr -pubkey -noout -out service-2026-1.pem
```

Move only `service-2026-1.pem` to the offline machine. Create the root key there and sign the list of trusted keys.

```bash
inkless keys root -out root.key        # prints the root thumbprint, published to verifiers as root.txt
inkless keys add -root root.key -list keys.json -kid service-2026-1 -public service-2026-1.pem
```

Keep `root.key` and its backup offline. Bring the signed list, `keys.json`, back to your admin machine.

## 3. Seal certificate

Send `seal.csr` to your certificate authority. Check [which readers will trust your seal](key-management.md#seal-certificate). Save the issuer's root as `seal-ca.pem`. Put your service certificate first in `chain.pem`, followed by any intermediate certificates.

### If you run your own certificate authority

Use OpenSSL on the offline machine. Keep `seal-ca.key` there along with the root key.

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

Any CA must issue an ECDSA P-256 certificate with key usage digitalSignature or nonRepudiation. If it sets extended key usages, one must be documentSigning (`1.3.6.1.5.5.7.3.36`) or anyExtendedKeyUsage. Renew before the certificate expires. The server needs a valid certificate today. Inkless checks older packages at the time they were signed.

## 4. Timestamp authority

Set `INKLESS_TSA_URL` to an RFC 3161 service that accepts HTTPS. These examples responded to Inkless on 2026-11-29. Check availability and terms before using one.

| URL | Root for `tsa-ca.pem` | Use |
|---|---|---|
| `https://timestamp.sectigo.com` | USERTrust RSA Certification Authority (in OS trust stores) | Free, no availability commitment |
| `https://zeitstempel.dfn.de` | DFN-Verein Community Root CA 2022 | German research network; check its terms |
| `https://freetsa.org/tsr` | Self-signed `www.freetsa.org` | Testing only |

Production rejects HTTP-only endpoints. If delays matter, choose a [provider with an availability commitment](key-management.md#timestamp-authority).

Request a sample timestamp and inspect its certificates. Use the issuer details to identify the root certificate with your provider.

```bash
echo probe > probe.txt
openssl ts -query -data probe.txt -sha256 -cert -out q.tsq
curl -sS -H 'Content-Type: application/timestamp-query' --data-binary @q.tsq -o r.tsr "$INKLESS_TSA_URL"
openssl ts -reply -in r.tsr -token_out -out token.der
openssl pkcs7 -inform DER -in token.der -print_certs -noout
```

Get the root directly from your provider or export it from your system trust store. Save it as `tsa-ca.pem` and verify the sample response.

```bash
openssl ts -verify -in r.tsr -queryfile q.tsq -CAfile tsa-ca.pem
```

## 5. SMTP and DNS

Use any provider with SMTP over STARTTLS (port 587) or implicit TLS (465), such as Amazon SES, Postmark, Mailgun or SendGrid. For Amazon SES, follow these steps.

1. Verify the sending domain in SES and add the three DKIM CNAME records it shows.
2. Request production access. In the SES sandbox, mail reaches only verified addresses.
3. Create SMTP credentials in SES. They differ from IAM access keys.

```bash
INKLESS_SMTP_URL="smtp://$SMTP_USER:$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$SMTP_PASSWORD")@email-smtp.eu-central-1.amazonaws.com:587?from=sign@example.test"
```

SES passwords can contain `+` and `/`. The example encodes them for use in a URL. Encode the username too if it contains special characters. Without `from=`, mail comes from `inkless@<public host>`. To help codes reach the inbox, check these DNS records.

- **SPF**: a TXT record on the from domain (or the provider's custom MAIL FROM domain) including the provider, for example `v=spf1 include:amazonses.com ~all`.
- **DKIM**: the records the provider gives you.
- **DMARC**: a TXT record at `_dmarc.<from domain>`, for example `v=DMARC1; p=none; rua=mailto:dmarc@example.test`. Move to `p=quarantine` once reports show SPF and DKIM passing.

## 6. Database and document storage

For one server, you can keep the defaults of SQLite and local files. For several servers, use PostgreSQL or MySQL with S3. Inkless updates the database on startup, so give its database user permission to create tables. Replace the sample passwords below before running the commands.

### PostgreSQL

```sql
CREATE ROLE inkless LOGIN PASSWORD 'change-me';
CREATE DATABASE inkless OWNER inkless;
```

`INKLESS_DATABASE_URL=postgres://inkless:PASSWORD@db.example.test:5432/inkless?sslmode=verify-full`

### MySQL

```sql
CREATE DATABASE inkless;
CREATE USER 'inkless'@'%' IDENTIFIED BY 'change-me';
GRANT ALL ON inkless.* TO 'inkless'@'%';
```

`INKLESS_DATABASE_URL=mysql://inkless:PASSWORD@db.example.test:3306/inkless`

### S3

Set `INKLESS_BLOB_URL`, for example `s3://bucket/prefix?region=eu-central-1`. Adapt the policy below to your bucket. Without `s3:ListBucket`, S3 answers 403 instead of 404 for a missing object. Only `inkless blobs gc` needs `s3:DeleteObject`.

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

Point the domain at the host and open ports 80 and 443. Put `keys.json`, `chain.pem`, `seal-ca.pem` and `tsa-ca.pem` in `keys/`. These are public files. Make them readable by container user 65532. Keep private keys out of that folder.

### Create `compose.yaml`

This example uses PostgreSQL. If you already have a database, adjust the connection settings and service dependencies.

```yaml
services:
  inkless:
    image: ghcr.io/edgar4/inkless:v0.4.0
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

### Create `Caddyfile`

Caddy obtains the HTTPS certificate and supplies the client address in `X-Forwarded-For`.

```
{$DOMAIN} {
	reverse_proxy inkless:8080
}
```

### Create `.env`

Only the operator should be able to read this file. Set `VAULT_TOKEN` for Transit. Use the AWS settings for AWS KMS or S3. With an instance role, leave the access keys empty. Without AWS, leave all three AWS values empty.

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

### Start Inkless

Replace the sample app addresses. Save the API key and webhook secret as soon as `apps create` prints them. You only see them once.

```bash
docker compose run --rm inkless keys publish -list /keys/keys.json -chain /keys/chain.pem \
  -seal-ca /keys/seal-ca.pem -tsa-ca /keys/tsa-ca.pem
docker compose run --rm inkless apps create -name "My App" -origin https://app.example.test \
  -webhook-url https://app.example.test/hooks
docker compose up -d
mkdir trust && docker compose run --rm --user "$(id -u):$(id -g)" -v "$PWD/trust:/trust" inkless keys trust -out /trust
```

If Inkless won't start, read `docker compose logs inkless`. Check for missing settings, HTTP URLs where HTTPS is required, and a certificate or key list that doesn't match the signing key.

Give [verifiers](verification.md) the `trust/` folder. Share `trust/root.txt` separately through a channel you control so people can confirm its value. Before upgrades, [verify the image signature](operations.md#docker) and pin the image by digest.

## Checklist

1. Can the server and admin use the selected service key?
2. Did you back up the offline root and sign the list with the service's public key?
3. Does `chain.pem` start with the certificate for `seal.csr`? Did you save `seal-ca.pem`?
4. Does `openssl ts -verify` succeed with `tsa-ca.pem`?
5. Can the mail relay reach real recipients? Check SPF, DKIM, DMARC and sandbox restrictions.
6. Can Inkless create database tables and access the document store?
7. Do DNS, `compose.yaml`, `Caddyfile`, `.env` and `keys/` point to the right host and files?
8. After `keys publish`, `apps create` and `docker compose up -d`, does `https://<domain>/healthz` return `ok`?
9. Can verifiers get the trust files and confirm `root.txt` independently?
10. Sign a test request. [Check the ZIP and the PDF](verification.md) with the published files. Expect some checks to be `indeterminate` with the PDF alone.
