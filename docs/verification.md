---
title: "Verify a signed PDF offline"
description: "Check a signed PDF or evidence package with inkless verify, without a network connection. See which keys and certificates you need and what each check means."
---

# Check a signed document offline

If you have `evidence.zip`, start there. It includes the PDF and the signing history. If you have [only the PDF](#pdf-alone), you can still check its seal.

Use Inkless v0.2.0 or later to read both package versions. The `inkless verify` command and the Go `verify` package work without a network connection.

<a id="trying-it"></a>

## Try a sample package

From the repository root, check the sample package with the test files supplied alongside it.

```bash
inkless verify -root "$(cat testdata/fixture/root.txt)" -seal-ca testdata/fixture/seal-ca.pem \
  -tsa-ca testdata/fixture/tsa-ca.pem testdata/fixture/evidence.zip
```

Look for `Result: passed`. To make a fresh sample, run `go run ./examples/e2e -out /tmp/inkless-sample`. It prints the matching command. Use the test keys only with test files.

<a id="trust-inputs"></a>

## Get the keys and certificates

For a real document, ask the server operator to run `inkless keys trust -out trust/`. Get the files through a separate channel you trust. Someone who sends you a changed package could also send you their own keys.

Save the folder next to `evidence.zip` and run the following command.

```bash
inkless verify -root "$(cat trust/root.txt)" -keys trust/keys.json \
  -seal-ca trust/seal-ca.pem -tsa-ca trust/tsa-ca.pem evidence.zip
```

| File | What Inkless uses it for | If you leave it out |
| --- | --- | --- |
| `root.txt` | Identifies the key that signs the list of trusted keys | Inkless can't confirm who signed the list. |
| `keys.json` | Includes updates such as a [reported key compromise](key-management.md#compromise) | Inkless uses the list inside the package. |
| `seal-ca.pem` | Identifies the certificate authorities you trust for the PDF seal | The seal check is `indeterminate`. |
| `tsa-ca.pem` | Identifies the authorities you trust for timestamps | Both seal and timestamp checks are `indeterminate`. |

## Read the result

- **`passed`** means every check passed. It doesn't establish who was at the keyboard, authenticate handwriting or validate a printout.
- **`failed`** means at least one check failed. Read its reason before relying on the document.
- **`indeterminate`** means nothing failed but at least one check lacked information. Look for missing files or a missing trust setting.

For scripts, add `-json` and read the result. **Exit code 0 includes `indeterminate`.** A failed check returns 1 and a command usage error returns 2. Repeat `-keys` to supply more lists.

```
inkless verify [-root THUMBPRINT] [-keys keys.json]... [-seal-ca seal-ca.pem] [-tsa-ca tsa-ca.pem] [-json] <evidence.zip | final.pdf>
```

## Checks

| Check | Question it answers |
| --- | --- |
| `package` | Does the ZIP contain exactly the expected files? Inkless checks the manifest, each SHA-256 digest and the request ID. |
| `document` | Does the finished PDF start with the exact original bytes? Inkless compares both files against their recorded digests, D0 and D1. |
| `evidence` | Is the signing history intact? Inkless checks the standard JSON layout, each event's link to the previous one and the signature in `evidence.jws`. |
| `timestamp` | Did the evidence signature exist by the stated time? Inkless checks `evidence.tsr` against the SHA-256 digest of `evidence.jws` and the trusted timestamp certificates. |
| `seal` | Does the seal cover the whole PDF except its own signature slot? Inkless checks the CMS signature, `signing-certificate-v2`, the signature timestamp and the certificate chain. |
| `attribution` | Does each `signer.signed` event refer to D0, record consent to that version and show a successful check? Rely on this answer only if `evidence` passed. |

### How Inkless checks the signing key

Inkless looks up the key ID (`kid`) in the newest list signed by the trusted root. It checks whether the key was valid at the trusted timestamp. Without one, the evidence check uses `created_at`. If the key was compromised and time is uncertain, the result is `indeterminate`.

The seal certificate must match a listed key valid at the signature timestamp, chain to a trusted authority and allow `digitalSignature` or `contentCommitment`. A missing key or untrusted list leaves the result `indeterminate`. Inkless reads `/ByteRange` directly to locate signatures without parsing the whole PDF.

<a id="pdf-alone"></a>

## If you only have the PDF

Run the same command with `final.pdf` in place of `evidence.zip`. Include `-keys` and `-root` so Inkless can check whether someone reported the key as compromised. Without a list it can miss that warning.

The `document` check can pass if the seal covers the file and the digest matches. The `seal` check still runs. Expect `package`, `evidence`, `attribution` and `timestamp` to be `indeterminate`. The PDF has its own signature timestamp, but the separate evidence timestamp lives in the ZIP.
