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
| Forwarded or replayed session link | One-use, 10-minute session bound to one signer. Inkless's email code to the signer's address is still required. | I2 |
| Replayed or guessed email code | 6 digits, hashed at rest, 10-minute expiry, 5 attempts, single use, bound to the session | I2 |
| Wrong signer (a link reaches someone else) | Session refused unless the assertion email equals the signer email. The code goes to the signer's address, not the requester's. | I2 |
| Compromised integrator forging assertions | The assertion alone cannot sign. Inkless's own email code proves control of the address. Evidence stores the assertion as received, so a forged assertion stays visible. | I2 |
| Document substitution | Document immutable after upload with expected-digest check. Ceremony serves the stored bytes. Sign rechecks D0. Evidence and seal bind D0 and D1. | I1 (verify), I2 |
| Race: revoke vs sign, two tabs, expiry | Single transaction with row lock and rechecks. Losers get 409. Idempotency by session nonce. | I2 |
| Webhook spoofing and replay | Standard Webhooks HMAC, 5-minute timestamp window, dedupe by id, ignore stale `sequence`, reconcile by GET | I2 |
| Malicious PDF (parser bugs, bombs) | In-process parsing with size and page caps, reject encrypted, recover from parser panics. The verifier caps zip entries, sizes and names. | I1 (verifier), I2 (upload) |
| Storage leak | Encryption at rest, private by default, artifacts only via authenticated API | I2 |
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
