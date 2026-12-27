---
title: "Evidence package format"
description: "What evidence.zip contains: the original and finished PDF, the hash-chained signing record with its signature and timestamp, and the signed key list."
---

# Inside the evidence package

Open `evidence.zip` to see the original PDF, the finished copy and the record of each signing decision. To check a package without writing code, follow the [verification guide](verification.md).

## What the package proves

Inkless seals the PDF and signs the record on behalf of the service. Each signer agrees to the document without having to manage a signing key. The events record what the app said about them, how Inkless verified them and what they agreed to.

The seal and evidence signature let you detect changes. The timestamps show that the signed files existed by a particular time. This record can't establish a person's identity or settle the legal effect of a signature.

### Which version do I need?

Starting with v0.2.0, Inkless writes `inkless-evidence/2` in both the manifest and evidence. These values must match. Upgrade verifiers first. New verifiers also read `inkless-evidence/1`, but old ones reject v2 even if [nobody draws a signature](adr/0012-printed-signatures.md).

## Files

Expect exactly eight entries, with no separate directory entries or extra files.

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

The manifest is an unsigned packing list. It can reveal accidental damage. To detect deliberate changes, check the JSON Web Signature (JWS), timestamp and PDF seal.

## Which bytes each check covers

A digest is a short value calculated from a file. Change the file and the digest should change too. D0 identifies the original PDF and D1 identifies the finished one.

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

The file records the request, both document digests, the people involved, the consent text and the events in order. The examples below show the structure with placeholder values.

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

Events use the same names as the API (`request.issued`, `signer.ready`, `signer.viewed`, `signer.signed`, `signer.declined`, `request.completed`, ...). Here is an example of `signer.signed` when the signer used an email code.

```json
{"document_sha256": "D0",
 "consent": {"version": "...", "accepted": true},
 "challenge": {"method": "email_code", "result": "passed", "attempts": 1},
 "assertion": {"subject": "...", "email": "...", "method": "...", "authenticated_at": "...", "assurance": "..."},
 "drawing": [[[40,100],[65,48],[80,120]],[[35,128],[110,128]]],
 "ip": "...", "user_agent": "..."}
```

In v2, `drawing` is optional. Each stroke is a nonempty array of integer `[x,y]` points measured from the top left of a 720 × 216 pad. Coordinates include both endpoints. At most 1,024 points are allowed in total and at least one stroke must move. Inkless omits the field for an empty pad. Anyone with the package can read the strokes. The seal covers the rendered mark in the PDF, and the event hash chain covers the coordinates.

Inkless saves `assertion` exactly as the app sent it. When a signer opens an emailed invitation, Inkless writes the assertion itself with `method` `email_invitation`, the signer's email as `subject` and `authenticated_at` set to when they opened the link. Check `challenge.method` to see which verification method actually succeeded.

### Hash chain

Start with `seq` 1 and a `prev_hash` of 64 zeros. For each event, remove only `hash`, put the rest in RFC 8785 order and calculate SHA-256. Compare the lowercase hexadecimal result with `hash`. Include unfamiliar fields.

Each following event must have the next sequence number and the previous event's `hash` as its `prev_hash`. A gap or broken link means the chain fails verification.

## Key list (`keys/keys.json`, `/.well-known/inkless/keys.json`)

Inkless signs the list with ES256 and stores it in flattened JWS JSON format. The protected header includes the root public key as `jwk`. The payload uses the same standard JSON layout (RFC 8785) as the evidence.

```json
{"format": "inkless-keys/1", "issued_at": "RFC 3339",
 "keys": [{"kid": "...", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": "...", "y": "..."},
           "not_before": "...", "not_after": "... optional",
           "status": "active|retired|compromised", "compromised_at": "... optional"}]}
```

Compare the root's RFC 7638 SHA-256 thumbprint (base64url) with the value you trust. Of the lists signed by that root, use the one with the latest `issued_at`.

Use the dates to decide whether a key was valid. The `status` label alone can't tell you. The timestamp must be at or after `not_before`, at or before `not_after` if present, and strictly before `compromised_at` if present. See [how to manage keys](key-management.md).

## How Inkless builds the ZIP

1. Add the summary and timestamped seal to the original PDF. Calculate D1.
2. Put both digests and the linked events in `evidence.json` using RFC 8785.
3. Sign those bytes and save the signature as `evidence.jws`.
4. Get a timestamp for the SHA-256 digest of that signature and save it as `evidence.tsr`.
5. Include the key list and seal certificates. Write `manifest.json` first, then the remaining ZIP entries in name order.
