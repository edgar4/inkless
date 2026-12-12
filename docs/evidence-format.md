# Evidence package format v2

For anyone who stores, parses or independently verifies Inkless evidence packages. This page specifies the contents of `evidence.zip`, the canonical `evidence.json`, the event hash chain, the evidence signature and the signed key list.

Inkless v0.2.0 writes `inkless-evidence/2` in both the manifest and evidence. These values must match. The verifier also accepts `inkless-evidence/1`. Upgrade verifiers first because older versions reject v2 packages, even when nobody draws. [ADR 0012](adr/0012-printed-signatures.md) describes the change.

## What the package proves

The **seal** and the **evidence signature** prove that Inkless issued this `final.pdf` and this evidence and that neither has changed since. The **timestamps** prove they existed no later than the stated time. The **events** record what happened in the signing ceremony: identity assertion received from the application, email code result, consent, sign. That record is what links each person to their action. Inkless applies the cryptographic seal as the certificate holder. Signers do not hold signing keys. The package proves what was recorded. It does not prove who a person is, and it makes no claim about legal effect.

## Files

`evidence.zip` contains exactly these entries (no directories, no other files):

| Entry | Content |
|---|---|
| `manifest.json` | Canonical JSON: `format`, `request_id`, `files` (entry name to lowercase hex SHA-256 of that entry's bytes, for every entry except the manifest). |
| `original.pdf` | The exact bytes signers reviewed. |
| `final.pdf` | `original.pdf` followed by one incremental update that appends the signing summary page and applies the seal. |
| `evidence.json` | RFC 8785 canonical JSON, schema below. |
| `evidence.jws` | Detached compact JWS, ES256, protected header `{"alg":"ES256","kid":...}`, over the bytes of `evidence.json`. |
| `evidence.tsr` | DER RFC 3161 TimeStampToken (CMS SignedData) whose message imprint is SHA-256 of the bytes of `evidence.jws`. |
| `keys/keys.json` | The signed key list current when the package was built (see below). |
| `keys/seal-chain.pem` | PEM certificates: seal certificate first, then intermediates. |

The manifest is not signed. It detects accidental damage and lists contents. Integrity against tampering comes from the JWS, the timestamp and the seal.

## Digests: exactly which bytes

| Name | Algorithm | Covers |
|---|---|---|
| D0 (`document.sha256`) | SHA-256 | All bytes of `original.pdf`. |
| D1 (`document.final_sha256`) | SHA-256 | All bytes of `final.pdf`. |
| `document.original_revision_length` | n/a | Must equal `document.size`. The first that many bytes of `final.pdf` equal `original.pdf`. |
| Seal message digest | SHA-256 | `final.pdf` bytes `[0, b)` followed by `[c, c+n)`, where `/ByteRange [0 b c n]`, `c+n` is the file length and `[b, c)` is exactly the hex string `<...>` of `/Contents`. |
| Seal signature timestamp | per token (SHA-256) | The seal's CMS `SignerInfo.signature` value. |
| Event hash | SHA-256 | RFC 8785 form of the event object without its `hash` member. |
| JWS | ES256 | `BASE64URL(protected) || "." || BASE64URL(evidence.json bytes)`. |
| `evidence.tsr` imprint | SHA-256 | The bytes of `evidence.jws` (ASCII compact serialisation). |
| Manifest entries | SHA-256 | Each entry's bytes as stored in the zip after decompression. |

## evidence.json

```json
{
  "format": "inkless-evidence/2",
  "created_at": "RFC 3339 UTC",
  "application": {"name": "..."},
  "request": {"id": "...", "external_ref": "...", "routing": "parallel|sequential",
              "assurance": "...", "expires_at": "RFC 3339"},
  "document": {"sha256": "D0", "size": 0, "pages": 0, "original_revision_length": 0,
               "final_sha256": "D1", "final_size": 0},
  "signers": [{"ref": "...", "name": "...", "email": "...", "order": 1}],
  "consent": {"version": "...", "text": "full text shown to signers"},
  "events": [{"seq": 1, "type": "...", "at": "RFC 3339", "signer": "ref, optional",
              "data": {}, "prev_hash": "hex", "hash": "hex"}]
}
```

Event types are the API event types (`request.issued`, `signer.ready`, `signer.viewed`, `signer.signed`, `signer.declined`, `request.completed`, ...). Event data for `signer.signed`:

```json
{"document_sha256": "D0",
 "consent": {"version": "...", "accepted": true},
 "challenge": {"method": "email_code", "result": "passed", "attempts": 1},
 "assertion": {"subject": "...", "email": "...", "method": "...", "authenticated_at": "...", "assurance": "..."},
 "drawing": [[[40,100],[65,48],[80,120]],[[35,128],[110,128]]],
 "ip": "...", "user_agent": "..."}
```

In v2, `drawing` is optional. Each stroke is a nonempty array of integer `[x,y]` points measured from the top left of a 720 × 216 pad. Coordinates include both endpoints. At most 1,024 points are allowed in total and at least one stroke must move. Inkless omits the field for an empty pad. Anyone with the package can read the strokes. The seal covers the rendered mark in the PDF, and the event hash chain covers the coordinates.

`assertion` is stored as received from the application.

### Hash chain

Events are ordered and `seq` starts at 1 with no gaps. Event 1 has `prev_hash` of 64 zeros. Each later `prev_hash` is the previous event's `hash`. `hash` = lowercase hex SHA-256 of the RFC 8785 form of the event object with the `hash` member removed. Verifiers compute this over the event exactly as stored, so unknown members are covered too.

## Key list (`keys/keys.json`, `/.well-known/inkless/keys.json`)

Flattened JWS JSON serialisation, ES256, protected header with `jwk` = root public key. The payload is canonical JSON:

```json
{"format": "inkless-keys/1", "issued_at": "RFC 3339",
 "keys": [{"kid": "...", "alg": "ES256", "jwk": {"kty": "EC", ...},
           "not_before": "...", "not_after": "... optional",
           "status": "active|retired|compromised", "compromised_at": "... optional"}]}
```

Verifiers pin the root's RFC 7638 SHA-256 thumbprint (base64url). A key is usable at time t if `not_before <= t`, `t <= not_after` (when set), and `t < compromised_at` (when set).

`status` is informational; validity comes from the times. When several lists signed by the pinned root are available, verifiers use the one with the latest `issued_at`. Lists are produced with `inkless keys` ([key-management.md](key-management.md)).

## Order of production

1. Seal `original.pdf` into `final.pdf` (incremental update with signature timestamp). Compute D1.
2. Build `evidence.json`: fill document digests, link the event chain, canonicalise.
3. Sign it: `evidence.jws`.
4. Timestamp SHA-256(`evidence.jws`): `evidence.tsr`.
5. Add the key list and seal chain, write `manifest.json`, zip (manifest first, then names in order).
