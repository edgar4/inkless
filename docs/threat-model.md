# Threat model

For security reviewers, operators and integrators deciding what Inkless can be relied on for. This page covers assets, actors, assumptions, threats and their mitigations, the precise guarantees, and residual risks.

Scope: Inkless v0.1, assurance level "email-verified simple electronic signature". This page states technical properties only and makes no claim about legal effect in any jurisdiction. No system is completely secure. The goal is no known weakness, defence in depth, and an honest list of what remains.

## Assets

- Stored documents and their digests (D0).
- Request and signer state, and the event log.
- The service key (seal and evidence), the offline key-list root, webhook secrets, API keys, and the code-hashing secret.
- Final PDFs and evidence packages.
- Personal data: signer names, emails, IP addresses, user agents.

## Actors and trust

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Integrating application | Asserting that its logged-in user is who it says | Proving control of the signer's email; anything after the session is issued |
| Signer | Their own actions | Other signers' actions |
| Inkless operator | Running the service and protecting its database and signing key | Changing evidence without detection after it is timestamped |
| TSA | Time | Anything else |
| Verifier | Configuring trust anchors correctly | n/a |

## Assumptions

- TLS terminates in front of Inkless, at a reverse proxy or load balancer, with a valid certificate for `INKLESS_PUBLIC_URL`. If `INKLESS_TRUST_PROXY=true`, that proxy appends the client address to `X-Forwarded-For`.
- Only the service can use the signing key, and only the operator can read or write the database.
- The key-list root key is kept offline. Verifiers obtain `root.txt` through a channel other than the packages.

## Threats and mitigations

| Threat | Mitigation |
|---|---|
| Forwarded, prefetched or replayed session link | The link expires in 10 minutes and works once. GET only shows an interstitial page; the POST that consumes the link is CSRF-protected. The ceremony is then bound to that browser by an HttpOnly, SameSite cookie for 30 minutes. The email code to the signer's address is still required. |
| Guessed email code | 6 digits, HMAC-hashed at rest with a server secret, 10-minute expiry, single use, bound to the session. Limits: 5 attempts and 3 sends per session; per signer and request across all sessions, 10 opened sessions, 10 sends and 10 failed codes, after which the signer is locked; the counters reset 24 hours after the signer's last counted activity. The chance of guessing is at most about 10 in 10⁶ per signer, request and day. Mail failures do not consume a send. |
| Wrong signer (a link reaches someone else) | A session is refused unless the signer may act and the assertion email equals the signer email. The code goes to the signer's address, not the requester's. |
| Compromised integrator forging assertions | The assertion alone cannot sign: the email code proves control of the address. The evidence stores the assertion as received. |
| Document substitution | Upload requires `X-Expected-SHA256`. Documents are immutable. Signing requires that this session opened the stored bytes as a full document, not only the embedded preview (recorded server-side), and rechecks the digest against D0. Evidence and seal bind D0 and D1. |
| Races: revoke vs sign, two tabs, expiry | Each transaction rechecks state, expiry, turn, session, challenge and digest, and writes only if the stored versions are unchanged. Losers retry or get 409 and change nothing. Tested on SQLite, PostgreSQL and MySQL. |
| Webhook spoofing and replay | Standard Webhooks HMAC with a constant-time comparison and a 5-minute window (`client.VerifyWebhook`). Receivers dedupe by id, ignore stale `sequence`, and reconcile by GET. Redirects are not followed. |
| SSRF through webhook URLs | In production, connections to loopback, link-local and cloud metadata (including AWS's `fd00:ec2::254`), unspecified and multicast addresses are refused at dial time, after DNS resolution. Private and shared (CGNAT) addresses are refused too unless the operator sets `INKLESS_WEBHOOK_PRIVATE=true`. Stored delivery errors are classified, with no URLs or credentials. |
| Malicious PDF (parser bugs, bombs, hangs) | Uploads are capped at 20 MiB and 200 pages. A structural pre-scan rejects unbalanced or deeply nested objects before the PDF library parses anything, because that library can loop forever on some malformed input; it also inflates and checks every object stream, however its dictionary is spelled. Encrypted, already-signed (including signature fields nested in the form tree) and unsealable PDFs are rejected. Merging uploads runs at most two at a time and is canceled after 30 seconds. `POST /v1/verify` runs a bounded number of verifications at once. The verifier locates signatures without parsing the PDF. The document is served with `Content-Security-Policy: default-src 'none'` and can be framed only by the signing page. Fuzz tests cover the upload checker, the verifier, the zip reader, key lists, event chains, webhooks and API JSON. |
| Oversized or slow requests | Body limits on every handler (64 MiB for verify, 16 KiB for ceremony forms), 64 KiB of headers, header and body timeouts, and a 30-second verification limit. |
| Browser attacks on the ceremony | A strict CSP: no inline script or style, no third-party origins, `frame-ancestors 'none'`, `form-action 'self'`, `base-uri 'none'`. Also `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP, `X-Frame-Options: DENY`, HSTS on https, `Cache-Control: no-store`, and CSRF nonces on every form. |
| Spoofed client IP in evidence | `X-Forwarded-For` is used only with `INKLESS_TRUST_PROXY=true`. The right-most entry is taken and must parse as an IP; otherwise the socket address is used. |
| Storage leak | API keys and signing codes are stored hashed. Documents, artifacts, personal data and webhook secrets are not encrypted by Inkless; encryption at rest is the database's, disk's and bucket's job ([operations.md](operations.md#document-storage)). Documents and artifacts live in the blob store, addressed by SHA-256 and verified on every read, so a swapped object is refused, not served. Store credentials come from the AWS chain, never from URLs. No document or personal data in URLs. |
| Leaks through logs and errors | Logs carry ids, routes and outcomes, never emails, codes (outside development mode), tokens, secrets or document content. Unexpected errors return `500 internal` with no detail and are logged with a request id. |
| Theft of the signing key | With `transit:` or `awskms:` the key stays in OpenBao, Vault or AWS KMS, usable only through the service's token or IAM identity, and every use is logged there. A `file:` key can be copied by anyone who reads the host, its backups or its secrets store, and its use is not logged ([ADR 0011](adr/0011-key-providers.md)). The key list records rotation and `compromised_at`. Evidence and seals timestamped before a compromise still pass, and later ones fail ([key-management.md](key-management.md)). |
| Operator tampering with evidence | Hash-chained events, a JWS over canonical evidence, an independent RFC 3161 timestamp over the JWS, and a seal over the final PDF. Any change after the timestamp is detected. |
| Verifier misconfiguration | Trust anchors are explicit inputs. Missing anchors give `indeterminate`, never `passed`. The root is pinned by thumbprint. |
| Key-list downgrade | Every list must be signed by the pinned root, and the newest `issued_at` wins. A verifier that supplies a newer list sees its compromise markings even if the package embeds an older one. |
| Insecure deployment | A non-local public URL requires https, a signing key, an https TSA and an SMTP relay with TLS, or `serve` refuses to start. `serve` refuses a seal certificate that is expired, a CA, lacks the document-signing key usage or does not chain to the published seal roots. Development keys cannot be selected for a non-local URL. Development mode listens only on loopback unless `INKLESS_DEV=true`, and refuses a database that holds published production keys. |
| Supply chain | Dependencies are pinned by `go.sum`, tools by `tools/go.sum`, base images by digest, and CI actions by commit SHA. Release images are signed with cosign and carry an SBOM and a provenance attestation. CI runs govulncheck, gosec (in golangci-lint) and a Trivy image scan that fails on high or critical findings. Builds use `-trimpath`. |
| Container escape and tampering | Distroless static image, non-root user, no shell. The root filesystem can be mounted read-only, with one data volume. The compose file drops all capabilities and sets `no-new-privileges`. |

## Guarantees

If all six checks pass with correctly configured anchors:

- `final.pdf` and `evidence.json` are byte-for-byte what Inkless sealed and signed.
- `evidence.json` existed no later than the TSA's `genTime`, and it and the seal were signed with a key that was listed and not compromised at that time.
- `final.pdf` begins with exactly the bytes the signers were shown (D0).
- A visible signature can be copied. Treat the drawing as personal data and avoid logging form bodies.
- Each signer's record shows a `signer.signed` event bound to D0, with consent to the recorded text version and a passed email-code challenge.

The checks do **not** show that the person at the keyboard was the named person. They show that someone with the application's session and access to the signer's inbox acted.

## Residual risks

- **Email is the only factor.** Shared or compromised inboxes, or an integrator colluding with an inbox holder, defeat attribution.
- **Before the timestamp.** An operator with key and database access can fabricate evidence before it is timestamped. Detection relies on integrators mirroring events and on timestamp ordering.
- **TSA trust.** A compromised or misissuing TSA can attest wrong times.
- **One key for seal and evidence** (ADR 0008). Its compromise affects both.
- **PDF parsing dependency.** The `digitorus/pdf` and pdfsign libraries are trusted. The structural pre-scan guards known hang patterns but cannot exclude every parser bug. It is also strict: it rejects some valid but unusual PDFs (for example object streams with filters other than Flate).
- **PAdES level.** The seal is PAdES baseline B-T, validated with EU DSS (ADR 0007). It embeds no revocation data (B-LT), so long-term validation relies on the CA keeping revocation information available ([ADR 0002](adr/0002-pades-level.md)).
- **Data at rest.** Webhook secrets are stored in plain text, because the service must use them as HMAC keys. A database leak exposes them and the personal data, and a leak of the blob store exposes the documents; rotate the secrets after a database leak. Idempotency records keep API responses for 24 hours, including session URLs, which expire after 10 minutes and still need the email code.
- **No retention jobs.** Personal data stays until the operator deletes it ([operations.md](operations.md#retention)).
- **No API rate limiting.** API keys are 256-bit random values, so guessing them is not practical, but a valid key can still generate load. Put a rate limit at the proxy if integrators are not fully trusted.
- **Development mode logs codes.** Development mode writes signing codes to the log, with masked recipients. It is selected only for local URLs.
- **SQLite deployments** are single-instance. Two `serve` processes on one file are not supported.
- **Misreading results.** Verifiers who skip anchor configuration get `indeterminate`, and may misread it.
