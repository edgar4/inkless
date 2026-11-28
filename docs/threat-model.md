# Threat model (draft)

Scope: Inkless v0.1, assurance level "email-verified simple electronic signature". This document states technical guarantees only. It makes no claim about legal effect in any jurisdiction.

## Assets

- Stored documents and their digests (D0).
- Request and signer state, and the event log.
- Seal key, evidence signing key, key-list root key, webhook secrets, API keys.
- Final PDFs and evidence packages.
- Personal data: signer names, emails, IP addresses, user agents.

## Actors and trust

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Integrating application | Asserting that its logged-in user is who it says | Proving control of the signer's email; anything after the session is issued |
| Signer | Their own actions | Other signers' actions |
| Inkless operator | Running the service | Changing evidence without detection after it is timestamped |
| TSA | Time | Anything else |
| Verifier | Configuring trust anchors correctly | n/a |

## Threats and mitigations

| Threat | Mitigation | Status |
|---|---|---|
| Forwarded or replayed session link | The link opens once, within 10 minutes, and binds the ceremony to that browser by an HttpOnly cookie for 30 minutes. Inkless's email code to the signer's address is still required. | I2 (tested) |
| Replayed or guessed email code | 6 digits, HMAC-hashed at rest with a server secret, 10-minute expiry, 5 attempts, 3 sends per session, single use, bound to the session | I2 (tested) |
| Wrong signer (a link reaches someone else) | Session refused unless the signer is `ready`/`viewed` and the assertion email equals the signer email. The code goes to the signer's address, not the requester's. | I2 |
| Compromised integrator forging assertions | The assertion alone cannot sign. Inkless's own email code proves control of the address. Evidence stores the assertion as received, so a forged assertion stays visible. | I2 |
| Document substitution | Upload requires `X-Expected-SHA256`. Documents are immutable. The ceremony serves the stored bytes and posts their digest back; sign rechecks it against D0. Evidence and seal bind D0 and D1. | I1 (verify), I2 |
| Race: revoke vs sign, two tabs, expiry | One transaction locks the session, then the request row, and rechecks state, expiry, turn, session, challenge and digest. Losers get 409 and change nothing. Retries with the same session nonce return the first result. | I2 (tested) |
| Webhook spoofing and replay | Standard Webhooks HMAC, 5-minute timestamp window (`client.VerifyWebhook`), dedupe by id, ignore stale `sequence`, reconcile by GET. Webhook redirects are not followed. | I2 |
| Malicious PDF (parser bugs, bombs) | In-process parsing with a 20 MiB and 200-page cap, panics recovered; encrypted, already signed and unsealable PDFs rejected at upload. The ceremony serves PDFs to the browser's own viewer with a restrictive CSP. The verifier caps zip entries, sizes and names. | I1 (verifier), I2 (upload) |
| Storage leak | Documents, artifacts and personal data live in Postgres and are served only through the authenticated API or an active ceremony. Inkless does not encrypt columns itself: encryption at rest is the database and disk's job (I3 deployment guide). API keys and codes are stored hashed. No document or personal data in URLs. | I2 (partial) |
| Theft of signing keys | KMS keys usable only by the service identity, with every use logged with request id. Key list with rotation and `compromised_at`. Evidence timestamped before compromise stays assessable, and later evidence fails. | I1 (verifier logic), I3 |
| Operator tampering with evidence | Hash-chained events, JWS over canonical evidence, independent RFC 3161 timestamp over the JWS, seal over the final PDF. Changes after the timestamp are detected. | I1 |
| Verifier misconfiguration | Trust anchors are explicit inputs. Missing anchors give `indeterminate`, never `passed`. Root pinned by thumbprint. | I1 |
| Downgrade of key list | Every list must be signed by the pinned root. The newest `issued_at` wins, so a verifier that supplies a newer list sees its compromise markings even if the package embeds an older one. | I1 |

## Guarantees (precise)

If all six checks pass with correctly configured anchors:

- `final.pdf` and `evidence.json` are byte-for-byte what Inkless sealed and signed.
- `evidence.json` existed no later than the TSA's `genTime`, and it was signed with a key that was listed and not compromised at that time.
- `final.pdf` begins with exactly the bytes signers were shown (D0).
- Each signer's record shows a `signer.signed` event bound to D0, with consent to the recorded text version and a passed email code challenge.

The checks do **not** show that the person at the keyboard was the named person. They show that someone with the application's session and access to the signer's inbox acted.

## Residual risks

- Shared or compromised inboxes: email is a single factor.
- An integrator and an inbox holder colluding.
- An operator with key access can fabricate evidence before it is timestamped. Detection relies on the integrator mirroring events and on the timestamp ordering.
- TSA compromise or misissuance.
- Trust in pdfsign and the digitorus libraries (ADR 0001). The seal is not yet strict PAdES baseline (ADR 0002).
- Verifiers who skip anchor configuration get `indeterminate` and may misread it.
- Webhook secrets are stored in plain text (they are HMAC keys the service must use). A database leak exposes them; rotate after one.
- The development mailer writes codes to the log. It must never run in production; `serve` refuses the file signer, and so dev keys, outside `INKLESS_ENV=development`.
