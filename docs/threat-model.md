---
title: "Threat model: what a signed PDF proves"
description: "What Inkless guarantees about a signed document, who verifies the signer, how it handles common attacks and which risks remain."
---

# What you can trust

A signed lease raises two questions. Has anyone changed the file? What did each person agree to? Inkless checks the files and shows what the signing service recorded. It can't tell who was sitting at the keyboard or decide whether an agreement is legally binding.

## Guarantees

When you supply the right keys and certificates and [all six checks pass](verification.md#checks), you can confirm the following.

- The finished PDF starts with the exact original bytes. The recorded digests identify both the original (D0) and finished (D1) files.
- The PDF and `evidence.json` match what Inkless sealed and signed. The evidence existed by the timestamp authority's recorded time (`genTime`).
- The trusted key list shows that the signing key was valid at the relevant times and had no reported compromise covering those times.
- Each `signer.signed` event links to D0, records consent to the specified text and shows which verification method succeeded.

<a id="actors-and-trust"></a>

## Who verifies the signer?

By default your app identifies the signed-in user and Inkless checks access to the signer's email. Someone who controls both the session and inbox can sign. Shared inboxes weaken that check.

If you [reuse a verified login](integration.md#reuse-a-verified-login-and-review), Inkless can accept your app's account check and PDF review. Someone with access to that session may sign without an email code. A compromised app could make a false claim. With `app_review`, the app confirms review alone and Inkless still requires the code.

Inkless saves the app's original statement and the actual check separately. A drawing can be copied. Treat it as personal data and keep form contents out of logs.

<a id="assets"></a>

## What to protect

Protect the original and finished PDFs, evidence packages, signer details, request history and events. Names, emails, IP addresses and browser details can identify a person. Keep API keys, webhook secrets, the code-hashing secret, the service signing key and the offline root key private.

<a id="assumptions"></a>

## What the operator needs to do

- The operator controls access to the database and restricts use of the service key. Keep the key-list root offline.
- Verifiers obtain `root.txt` separately from the package and choose the certificate authorities they trust. The timestamp authority (TSA) supplies the time.
- A proxy or load balancer handles HTTPS with a valid certificate for `INKLESS_PUBLIC_URL`. Only enable `INKLESS_TRUST_PROXY` if clients can't bypass that proxy and it supplies the actual client address.

<a id="threats-and-mitigations"></a>

## How Inkless handles common risks

### Someone gets a signing link or guesses a code

Inkless checks that it's the signer's turn and that the email in the app's statement matches the request. Each link works once. A preview of the default link can't use it up. A protected POST starts a 30-minute browser session with an HttpOnly, SameSite cookie.

Default links last 10 minutes. A link for `app_session` lasts two minutes. Keep it out of email and logs. A trusted login lasts at most 30 minutes from the original login.

With `invite_by_email`, Inkless emails a link that lasts until the signer finishes or the request ends. It carries a keyed hash (HMAC) of the request and signer, so it can't be guessed or pointed at another signer. Anyone who gets the email can open it, but they still need a code sent to the same inbox, and each opening counts toward the 10 opened links. The evidence records the method `email_invitation`, so nobody can mistake it for a login to the app.

A six-digit code goes to the signer's address, works once in that session and expires after 10 minutes. Inkless stores a keyed hash (HMAC). It allows five attempts and three sends per session. A mail failure doesn't count as a send. Across sessions, each signer has 10 opened links, 10 sends and 10 failed attempts per request. Ten wrong guesses lock the signer out. Counters reset after 24 hours without counted activity.

### Someone swaps a PDF or signs while you revoke

Inkless compares the upload with `X-Expected-SHA256`, if you send it, and keeps the original fixed. By default the signer must open the full file. A preview is insufficient. If your app confirms review, it must show every page and check the digest itself.

Inkless rechecks the request, deadline, signing order, session, verification and document digest before saving a decision. If another change gets there first, Inkless retries or returns HTTP 409. Tests cover SQLite, PostgreSQL and MySQL.

### A webhook is forged, repeated or sent to an internal address

Use `client.VerifyWebhook` to check the Standard Webhooks signature. It compares HMAC values in constant time and allows five minutes of clock difference. [Skip duplicate events and check for gaps](integration.md#webhooks).

Inkless refuses redirects. In production it checks the actual address after DNS lookup and blocks loopback, link-local, unspecified, multicast and cloud metadata addresses, including `fd00:ec2::254`. It also blocks private and shared networks unless `INKLESS_WEBHOOK_PRIVATE=true`. Stored errors describe the failure without saving URLs or credentials.

### A file or request uses too many resources

Inkless limits uploads to 20 MiB and 200 pages. Before parsing a PDF it checks nesting, expands object streams and rejects broken structures that can trap a parser in a loop. It rejects encrypted files, existing signatures including nested form fields, and files it can't seal.

Only two merges can run at once. Merging and online verification each have a 30-second limit. Inkless caps concurrent verification work and locates seals without parsing the entire PDF. It limits headers to 64 KiB, signing forms to 16 KiB and verification requests to 64 MiB. Headers and bodies have timeouts.

Fuzz tests feed unexpected inputs to upload checks, verification, ZIP reading, key lists, event chains, webhooks and API JSON.

### Someone tries to misuse the signing page

Only the signing page can embed the PDF, which uses `Content-Security-Policy: default-src 'none'`. Signing pages block inline scripts and styles, third-party resources and framing. They use `frame-ancestors 'none'`, `form-action 'self'` and `base-uri 'none'`. Each form carries a value that protects against forged requests.

The browser also gets `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP, `X-Frame-Options: DENY`, HSTS over HTTPS and `Cache-Control: no-store`.

Only a trusted proxy can supply the recorded client IP. When enabled, Inkless uses the last address in `X-Forwarded-For` if it parses as an IP. Otherwise it uses the connection address.

### Someone obtains stored data or a signing key

Inkless hashes API keys and codes. [Encrypt the database, disk and bucket](operations.md#back-up-and-restore) to protect documents, personal data and webhook secrets. Inkless checks each stored file's SHA-256 digest on every read. Store credentials come from the AWS credential chain. Document contents and personal details stay out of URLs.

Production logs include IDs, routes and outcomes. Unexpected failures return `500 internal`. Use the request ID to find the log entry. Development mode can log email codes with masked addresses.

OpenBao, Vault and AWS KMS can sign without giving Inkless the private key. Protect the token or IAM identity and review provider audit logs. Anyone who can read a key file or its backups can copy it without leaving a signing log. [Report a compromised key](key-management.md#compromise) and distribute the new list.

### Someone changes the evidence or supplies an old key list

Each event links to the previous one. Inkless signs the complete record, obtains an independent RFC 3161 timestamp for the signature and seals the PDF. These checks reveal later changes.

The verifier uses the newest supplied list signed by the trusted root. Supply a current list to learn about compromises reported after the ZIP was created. Missing trust information can leave checks `indeterminate`.

### A deployment uses the wrong settings or image

`inkless serve` requires HTTPS, a signing key, an HTTPS timestamp service and an SMTP relay with TLS. It checks the seal certificate at startup. `inkless dev` refuses a signing key, a non-local public URL and a database with published production keys, and listens only locally unless `INKLESS_ADDR` says otherwise.

The build records dependencies in `go.sum` and `tools/go.sum`, pins base images by digest and Actions by commit, and uses `-trimpath`. Releases include a cosign signature, software inventory and build record. CI runs govulncheck, gosec and Trivy. High or critical image findings fail the scan.

The [Docker image](operations.md#docker) runs without a shell as a non-root user. You can make the root filesystem read-only. The development Compose file drops all capabilities and prevents the process from gaining privileges.

<a id="residual-risks"></a>

## What can still go wrong

- **Before the timestamp.** An operator with database and signing access could invent a record before requesting a timestamp. Keep your own copy of events and compare their order. A faulty or compromised TSA can give the wrong time.
- **Long-term checks.** One key signs the evidence and seals the PDF. A compromise affects both. The [B-T seal](adr/0007-strict-pades.md) doesn't include certificate revocation records. Later checks may depend on the issuer keeping them available.
- **PDF readers.** The checks reduce risk but can't rule out bugs in `digitorus/pdf` or pdfsign. Some valid files with unusual compression, including object streams using filters other than Flate, may be rejected.
- **Data leaks.** Database access exposes personal data and webhook secrets. Rotate those secrets after a leak. Saved API responses can include session links for 24 hours, even though the links expire sooner. Access to the file store exposes the documents.
- **Storage and traffic.** [Set a retention policy](operations.md#retention). Run only one server per SQLite file. API keys contain 256 random bits, but a working key can still generate heavy traffic. Set limits at the proxy if needed.
