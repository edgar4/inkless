# Verification

For anyone checking an Inkless evidence package or sealed PDF: relying parties, auditors and integrators. This page covers the `inkless verify` command, trust inputs, each check and what its result means.

`inkless verify` and the `verify` package check an evidence package or a sealed PDF offline. They make no network calls.

Use v0.2.0 or later for both v1 and v2 packages. The signed event can include the strokes shown on the PDF summary. Verification checks the integrity of the event and the sealed file. It cannot authenticate handwriting or validate a paper printout.

```
inkless verify [-root THUMBPRINT] [-keys keys.json]... [-seal-ca seal-ca.pem] [-tsa-ca tsa-ca.pem] [-json] <evidence.zip | final.pdf>
```

Exit status: `1` if any check failed, `2` on usage errors, otherwise `0`, which includes reports with `indeterminate` checks.

## Trust inputs

| Input | Used by | Missing means |
|---|---|---|
| `-root`: key-list root thumbprint | evidence | evidence is `indeterminate` (signature checked against an unauthenticated key) |
| `-keys`: newer signed key lists | evidence | the list embedded in the package is used |
| `-seal-ca`: seal anchors | seal | seal is `indeterminate` |
| `-tsa-ca`: TSA anchors | timestamp, seal | both are `indeterminate` |

The operator exports them with `inkless keys trust -out DIR` (`root.txt`, `keys.json`, `seal-ca.pem`, `tsa-ca.pem`). Get them through a channel other than the package itself. Key rotation and compromise are covered in [key-management.md](key-management.md).

## Checks

Each check is `passed`, `failed` or `indeterminate` (not enough evidence, or no trust anchor), with a reason. The result is `failed` if any check failed, otherwise `indeterminate` if any is indeterminate, otherwise `passed`.

1. **package**: manifest present and well-formed. Every required file is present. Every entry is listed with a matching SHA-256, with no extras. `request_id` matches the evidence.
2. **evidence**: `evidence.json` is canonical, the event chain is intact, and `evidence.jws` verifies under `kid` from the newest key list signed by the pinned root. The key must be valid at the trusted timestamp time. Without a trusted timestamp, `created_at` is used, except for a compromised key, which gives `indeterminate`.
3. **document**: SHA-256(original) = D0, `final.pdf` starts with the original bytes, SHA-256(final) = D1.
4. **seal**: a signature's byte range covers the whole file except its own Contents. The CMS signature and signing-certificate-v2 match. The signature timestamp is valid. The seal certificate chains to `-seal-ca` at the timestamp time and has the digitalSignature or contentCommitment key usage. Its public key must match a key-list entry that is valid at the timestamp time, which makes a compromised key fail the seal as well as the evidence. A key that is not listed, or a list not signed by the pinned root, gives `indeterminate`. The PDF is located by its `/ByteRange` entries without a full PDF parse, so hostile files cannot exhaust the verifier.
5. **attribution**: each signer has a `signer.signed` event bound to D0, with consent to the recorded version and a passed challenge. This reports what the evidence records, not who the person is. Rely on it only when **evidence** passed.
6. **timestamp**: `evidence.tsr` verifies, its imprint equals SHA-256(`evidence.jws`), and the TSA chains to `-tsa-ca`.

A changed byte in `final.pdf` fails both **document** and **seal**, because both cover every byte of it.

## PDF alone

Given only `final.pdf`, **seal** is checked, binding the key only if you pass a key list with `-keys`. Without one the reason says so: a compromised seal key would then go undetected. **document** passes when the seal covers the whole file and its digest matches. **attribution**, **evidence**, **package** and **timestamp** are `indeterminate`.

## Trying it

```bash
go run ./cmd/inkless-fixture -out /tmp/inkless-fixture
```

The command prints the matching `inkless verify` call. A pre-generated fixture is committed in `testdata/fixture/`.
