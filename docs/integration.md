---
title: "Add PDF signing to your app"
description: "Use the Inkless e-signature API to upload a PDF, name the signers, brand the signing pages, place signatures and receive webhooks when the files are ready."
---

# Connect your app to Inkless

Add electronic signatures to your app with the Inkless API. Your app decides who can sign and sends them to Inkless. Inkless shows the PDF, records each person's decision and tells your app when the files are ready.

Start with the [quick start](quickstart.md) or follow along with the [Go example](https://github.com/edgar4/inkless/blob/main/examples/client/main.go). For the exact fields and responses, see the [API reference](api.md).

## Setup

In development, `inkless dev` creates an app for you and saves its ID, API key and webhook secret in `.inkless/dev.env`. Its flags `-origin` and `-webhook-url` set your app's origin and the URL where it receives updates. They default to `http://localhost:3000` and no webhooks.

On any other server, register your app. Replace the two addresses with your app's origin and the URL where it receives updates.

```bash
inkless apps create -name "My App" -origin https://app.example.test -webhook-url https://app.example.test/hooks/inkless
```

Save the app ID, API key and webhook secret. Inkless shows them only once. Use the API key as a bearer token. Give each new POST operation its own [idempotency key](#idempotency) so you can retry it safely.

To change credentials later, `apps rotate-key` replaces the API key immediately. With `apps rotate-secret -overlap 24h`, Inkless signs updates with every unexpired secret. You have a day to switch your receiver to the new one.

## Match your brand

Signers should feel they never left your app. Each app has its own name, logo, colors, font and corner style, and Inkless uses them on every signing page, including the first one. Without these settings, the pages use a neutral blue-and-grey look.

```bash
inkless apps update -logo logo.svg -color "#2d6a4f" -background "#f3f1ea" -text "#1d2b24" \
  -font "Source Sans 3, Helvetica Neue" -radius 4 APP_ID
```

![The same signing step with the default look, a light brand and a dark brand](assets/screenshots/themes.webp)

| Flag | Sets | Default |
| --- | --- | --- |
| `-logo FILE` | PNG, JPEG, WebP or SVG up to 64 KB, shown in the header instead of the app name. Pass `-logo ""` to remove it. | App name |
| `-color` | Buttons, links and focus rings | `#1f4e79` |
| `-background` | Page background | `#f4f5f7` |
| `-surface` | Cards and the header | `#ffffff` |
| `-text` | Text | `#1b1b1b` |
| `-font` | Up to five font families, tried before the system font. Inkless doesn't load web fonts, so name fonts your signers have or that fall back well. | System font |
| `-radius` | Corner radius from 0 to 24 pixels | `8` |
| `-powered-by=false` | Removes the "Secured by Inkless" line from the footer | Shown |

Inkless checks contrast when you change colors. Text must reach 4.5:1 on the background and surface, and the brand color 3:1 on the surface, so signers can always read the consent text. Button text switches between white and near-black to stay readable.

Run Inkless on your own subdomain, such as `sign.example.com`, so the address matches too. See the [production guide](production.md).

<a id="default-email-code-flow"></a>

## Sign with an email code

### 1. Upload the PDF

Send the PDF to `POST /v1/documents` with `Content-Type: application/pdf`. To have Inkless check that it arrived intact, add its SHA-256 digest in `X-Expected-SHA256`. Servers up to v0.5.0 require it. Inkless rejects encrypted PDFs, PDFs that already have a signature and files over the [upload limits](operations.md#built-in-limits).

For a lease with an appendix, send both files as `pdf` parts of a `multipart/form-data` request. Inkless combines them in the order you send them. For this upload, `X-Expected-SHA256` covers the whole encoded body. In Go, use `client.UploadDocuments`. To combine them locally, use `inkless merge`.

### 2. Choose who signs and when

Send the document ID to `POST /v1/signing-requests`. Give each signer a stable `ref`, a `name` and an `email` address. Anyone can sign first unless you set `routing` to `sequential`; then signers go in list order, or by `order` if you set it. The request expires after 30 days unless you set `expires_at`. Use `external_ref` and `metadata` for your own records.

Choose [signature locations](#placing-signatures) and [how to verify signers](#reuse-a-verified-login-and-review) when you create the request. When you're ready, call `POST /v1/signing-requests/{id}/issue`. To correct an issued request, revoke it and create another.

### 3. Open a signing session

To have Inkless email the signers instead, see [Email signers their links](#email-signers-their-links) and skip this step.

When a signer is `ready` or `viewed` and logged in to your app, call `POST /v1/signing-requests/{id}/signers/{ref}/sessions`.

- Tell Inkless who logged in and how. Include `subject`, `email`, `method` and `authenticated_at` in the assertion. The email must match the request.
- Set `return_url` to a page on an allowed origin.
- Send the browser straight to the returned `url`. The default link expires in 10 minutes. Only pressing the button on the first page uses the link, so a mail scanner or link preview won't use it up.

### 4. Let the signer review and decide

Inkless emails a code. Once the signer enters it, they must open the full PDF before they can sign. Seeing the preview alone doesn't count. They can sign or decline.

**Draw your signature** lets the signer add a mark to the summary. Drawing is optional unless you assigned signature fields. Inkless receives the strokes only when the signer submits. Your app needs no extra call.

**Continue** takes the signer to `return_url?request_id=...&outcome=signed|declined`. Anyone can edit a URL, so confirm the outcome through a webhook or `GET /v1/signing-requests/{id}`.

### 5. Download the files

Wait for `request.completed`. Call `GET /v1/signing-requests/{id}/artifacts/{name}` once for `final.pdf` and once for `evidence.zip`. Limit access to both. Anyone with the PDF can see the signature marks.

### If a signer gets locked out

Each signer can open 10 links per request. Unopened links don't count. At the limit Inkless returns `429 too_many_sessions`. Ten wrong codes across sessions lock the signer out of that request (`423 signer_locked`).

The counts for sessions, codes sent and wrong guesses reset 24 hours after the last counted activity. To start over sooner, revoke the request and issue a new one.

## Email signers their links

Set `"invite_by_email": true` when you create the request. Inkless then emails each signer a link when it's their turn: everyone at once for parallel requests, one at a time for sequential ones. Your app doesn't create sessions. `invited_at` on each signer shows when the email went out.

- The link works until the signer finishes or the request ends. It works on more than one device. Opening it doesn't use it up, so mail scanners are harmless.
- The signer still confirms their email with a code before they can read and sign.
- After signing, the signer sees a confirmation page. There's no app to return to.
- The evidence records the assertion method `email_invitation`, so it shows that the signer arrived through the email.
- Requires the default `email_code` assurance.

In development, the email's link appears in the terminal or in Mailpit.

## Placing signatures

Send `signature_fields` when you create the request. In Go, set `SignatureFields`. Inkless picks the matching consent text (`v2`, or `v4` with `app_session`) and returns the positions in `metadata.signature_fields`. A server at v0.5.0 or earlier needs `consent_version` and `metadata.signature_fields` instead, which newer servers still accept.

Each person draws once and agrees to show that mark in all their assigned spots and on the summary. Drawing needs JavaScript. Without signature fields, people can sign without drawing.

```json
{"signature_fields":[{"signer":"buyer","page":2,"x":1000,"y":7500,"width":2500,"height":600}]}
```

The example puts the buyer's signature on page 2, starting 10% from the left and 75% from the top. It spans 25% of the page width and 6% of its height.

- Use the signer's `ref`. Page numbers start at 1.
- Measure from the top left of the page as displayed after rotation. The full width and height each count as 10,000 units.
- Use 1–50 fields. Give everyone at least one. Keep each field on the page, at least 500 units wide and 100 high, with no overlaps.
- Keep all metadata within 8 KiB. Inkless fixes the layout when you create the request and records it in `request.issued`.

## Reuse a verified login and review

If your app already verifies signers and shows the exact PDF, choose `app_session` on a new request. Inkless uses consent `v3` for the summary alone or `v4` with signature fields. Existing requests and the default `email_code` policy keep their separate email check.

1. Show all pages. Compare the digest of the displayed file with the issued PDF. If Inkless has no record of that review, the signer must open the PDF in Inkless.
2. When the signer chooses to continue, set `assertion.assurance` to `app_session` for a verified email account or `app_review` for document review alone. Send the original login time, never the time a token was refreshed.
3. Redirect the signed-in browser directly to the single-use URL. Keep the fragment after `#`. This link needs JavaScript and expires in **two minutes**. Never email or log it.

Anyone who controls a trusted session can sign without another inbox check. Inkless limits that trust to 30 minutes from login. Inkless asks for a code if the app confirms review alone, the login is stale or the login time is slightly ahead. A time more than five minutes ahead makes the request invalid. The evidence records what your app reported, which check Inkless used and what the signer agreed to.

<a id="idempotency"></a>

## Retry a request safely

Suppose your app uploads a lease and the connection drops before you get a response. Retry with the same `Idempotency-Key` to avoid doing the work twice. Use 1–255 characters. Inkless remembers the key for 24 hours. The verification endpoint saves nothing and needs no key, except on servers up to v0.5.0.

| What happened | What to do |
| --- | --- |
| The first call finished | Repeat the same method, path, `Content-Type`, `X-Expected-SHA256` and body. Inkless returns the saved response with `Idempotent-Replayed: true`, including saved 4xx responses. |
| `422 idempotency_key_reused` | You changed the request. Give the new operation a fresh key. |
| `409 idempotency_in_progress` | Wait and retry. After five minutes the next retry takes over a stalled operation. |
| 5xx or `409 conflict` | Retry with the same key. Inkless doesn't save 5xx or 409 responses. A conflict means other updates repeatedly finished first. |

## Webhooks

Inkless sends a POST to your webhook URL whenever a request changes. Events arrive in order for each request and can arrive more than once. Inkless sends `request.completed` only after both files are ready.

1. Check the [Standard Webhooks](https://www.standardwebhooks.com/) headers `webhook-id`, `webhook-timestamp` and `webhook-signature`. In Go, use `client.VerifyWebhook(secrets, r.Header, body, time.Now())`.
2. Skip event IDs you've already handled. Ignore a `sequence` at or below the last one saved for this request.
3. If a number is missing, call `GET /v1/signing-requests/{id}`. Save the current state and `sequence` together.
4. Return a 2xx response promptly. Inkless retries anything else, including redirects, for 72 hours. The wait starts at 10 seconds and doubles up to six hours. Check `GET /v1/webhook-deliveries?state=failed` for deliveries that ran out of retries.

Each event carries the whole request as of that event, so the simplest safe receiver saves it only when its `sequence` is higher than the saved one. Duplicates and late arrivals then change nothing. [`examples/receiver`](https://github.com/edgar4/inkless/tree/main/examples/receiver) does this in SQLite, catches up on missed updates and saves the files of completed requests outside the webhook handler. Run it next to `inkless dev -webhook-url http://localhost:3001/webhooks`.

<a id="reconciliation"></a>

## Catch up on missed updates

To catch updates your app missed, poll `GET /v1/signing-requests?updated_since=...`. Follow `next_cursor` through the results, which come in `(updated_at, id)` order. Save the last `updated_at` you processed.

Start the next poll a little earlier, for example five minutes before that time. A database change can finish late with an earlier timestamp. Use `id` and `sequence` to skip repeats.

A completed request's files follow a moment later, and `artifacts_ready` turns `true` without a new `sequence` or `updated_at`. Keep asking for the files of a completed request until you have them, as [`examples/receiver`](https://github.com/edgar4/inkless/blob/main/examples/receiver/main.go) does.

## Go client

This short example skips error handling. Check each error before using the result. See the [complete Go example](https://github.com/edgar4/inkless/blob/main/examples/client/main.go), and [`examples/receiver`](https://github.com/edgar4/inkless/blob/main/examples/receiver/main.go) for a webhook receiver.

```go
c := client.FromEnv()
r, err := c.StartSigning(ctx, pdf, client.CreateSigningRequest{
	InviteByEmail: true,
	Signers:       []client.SignerInput{{Ref: "buyer", Name: "Synthetic Buyer", Email: "buyer@example.test"}},
}, "contract-1042-v1")
r, err = c.WaitForArtifacts(ctx, r.ID, 0)
final, err := c.Artifact(ctx, r.ID, "final.pdf")
```

`StartSigning` uploads, creates and issues in one call. It derives a key for each step from the key you pass. Calling it again within 24 hours with the same key and the same inputs, for example after a crash, finishes the job without creating a second request. Use a key that names this signing operation, such as a contract ID with a version, and save it with your record. `WaitForArtifacts` polls until the files are ready and returns `client.ErrRequestEnded` if the request is declined, expires or is revoked. In a server, prefer webhooks to waiting.

`client.FromEnv` reads `INKLESS_API_URL` and `INKLESS_API_KEY`, falling back to `.inkless/dev.env` and `http://127.0.0.1:8080`. In production, set both variables or use `client.New(url, key)`.

If your app might restart during a request, save each key with its operation. Methods return `nil` on error, except `WaitForArtifacts`, which also returns the last request it read, if any. For API errors, inspect `Status`, `Code` and `Message` on `*client.Error`. For common mistakes, such as a missing idempotency key or a return URL on an unregistered origin, `Hint` suggests a fix. The HTTP API returns it as `error.hint`.

## TypeScript client

[`inkless-client`](https://www.npmjs.com/package/inkless-client) works the same way in Node.js 20.3 or later. It has no runtime dependencies, and its types come from the OpenAPI description.

```bash
npm install inkless-client
```

```ts
import { Inkless } from "inkless-client";

const inkless = Inkless.fromEnv();
const r = await inkless.startSigning(pdf, { signers: [buyer], invite_by_email: true }, "contract-1042-v1");
await inkless.waitForArtifacts(r.id);
const final = await inkless.artifact(r.id, "final.pdf");
```

Errors are `InklessError` with `status`, `code` and `hint`. `waitForArtifacts` throws `RequestEndedError` if the request ends without being completed, and accepts an `AbortSignal`. `verifyWebhook(secrets, req.headers, rawBody)` checks a webhook and returns the event.

<a id="cli"></a>

## Use the command line

To check a request from a terminal, set `INKLESS_API_KEY` and point `INKLESS_API_URL` at your server. Next to `inkless dev`, both come from `.inkless/dev.env`. These commands print JSON. The last one **revokes the request**.

```bash
inkless api get REQUEST_ID
inkless api list -since 2026-11-01T00:00:00Z
inkless api artifact -out final.pdf REQUEST_ID final.pdf
inkless api deliveries
inkless api revoke -reason "sent by mistake" REQUEST_ID
```

<a id="verification"></a>

## Check the finished files

To keep the files on your computer, use [offline verification](verification.md) with `inkless verify` or the Go `verify` package. Supply the root thumbprint you trust.

`POST /v1/verify` uploads the files to the server and checks them against its published keys and certificates. Read the report even if the server responds with HTTP 200. A check can still fail. If you get `429 verify_busy`, try again later.

<a id="contract-changes"></a>

## Upgrade notes

Check your current version before upgrading. The notes below cover changes in behavior. All existing endpoints, fields and event names stayed in place.

### v0.6.0

Upgrade to v0.5.0 and start it once before installing this release. Its database updates start from the v0.5.0 layout, and an older database refuses to start. With several servers on one database, stop the old ones before starting this release: the two versions count a signer's attempts separately.

#### Changes for operators

- `inkless serve` always needs the production settings. For development, run `inkless dev`, also in Docker (`docker run ... dev`). `INKLESS_DEV` is gone: `inkless dev` listens where `INKLESS_ADDR` says.
- The first `keys publish -chain` also sets the seal roots when the chain ends in its root certificate. Pass `-seal-ca` only for other roots.
- `keys trust` finds the `inkless dev` database when you run it next to it, as `apps` and `doctor` do.
- An AWS KMS key that isn't `ECC_NIST_P256` is refused when Inkless opens it. Evidence already required P-256.
- Each signer's counts of opened links, emailed codes and wrong codes start again from zero at the upgrade, which also ends a lockout early.
- Inkless no longer reads PDFs that a v0.1.0 release candidate saved inside the database. They stay in the database. Files uploaded with v0.1.0 or later are in the document store and are unaffected.
- The [deployment templates](production.md#7-run) pass `INKLESS_DATABASE_URL` and `INKLESS_WEBHOOK_PRIVATE` to the container, and mount `./secrets` for a key file. `./backup.sh` refuses to run with a database server outside the templates.

#### Changes for app developers

- [`signature_fields`](#placing-signatures) is a field of a new request, and Inkless picks the consent version: `v3` for `app_session`, `v2` or `v4` with signature fields. In Go, set `SignatureFields`; `SetSignatureFields` is gone.
- `X-Expected-SHA256` is optional on uploads. `POST /v1/verify` needs no `Idempotency-Key`.
- Inkless seals the files right after the last signature instead of while the last signer waits. `artifacts_ready` can be `false` for a moment after they return to your app. Wait for `request.completed` or use `WaitForArtifacts`.
- The Go `verify.Options` has no `Limits` field, and `client.New` ignores a trailing slash in the URL.
- The TypeScript client needs Node.js 20.3, gives up on a request after 30 seconds and adds `uploadDocuments` for several PDFs.

### v0.5.0

- `inkless dev` starts a development server with an app and a sample document, and needs no configuration. The `api` and `apps` commands and `client.FromEnv` read its settings. See the [quick start](quickstart.md).
- [`invite_by_email`](#email-signers-their-links) lets Inkless email signers their links. Signers now have `invited_at`, and requests have `invite_by_email`.
- `routing` defaults to `parallel` and `expires_at` to 30 days from now. Requests that set them behave as before.
- The Go client adds `StartSigning`, `WaitForArtifacts` and `FromEnv`. Errors for common mistakes include a `hint`. A [TypeScript client](#typescript-client) does the same in Node.js.
- `GET /readyz` checks the database and document store for load balancers. `inkless doctor` checks the whole setup. The Docker health check now calls `/readyz`.
- The [deployment templates](production.md#7-run) run Inkless with SQLite or PostgreSQL behind Caddy, with backup and restore scripts. [`examples/receiver`](#webhooks) is a webhook receiver for production.
- Webhooks that were queued behind another event of the same request now go out in the same run instead of one every two seconds.
- Apps can [match your brand](#match-your-brand) with a logo, colors, font and corner radius. The start page now uses the app's look and the request's language.
- The signing pages have a light header instead of a solid brand-colored bar. The footer no longer names Inkless in its first line. A "Secured by Inkless" line follows unless you set `-powered-by=false`.
- `apps create` and color changes in `apps update` reject colors with too little contrast. Other updates to an existing app still work.

### v0.4.0

New requests can [reuse a verified login and PDF review](#reuse-a-verified-login-and-review) with `app_session` and consent `v3` or `v4`. The record shows which check succeeded.

### v0.3.0

Use consent `v2` to [choose where signatures go](#placing-signatures). The `request.issued` event records the layout from the request metadata.

### v0.2.0

**Upgrade verifiers before servers.** New ZIPs use `inkless-evidence/2`. The verifier still reads v1. The `signer.signed` event can include [drawn strokes](adr/0012-printed-signatures.md) in the evidence. Webhooks and endpoint names stayed the same.

#### Changes for server operators

- Replace `INKLESS_KMS_KEY` with `INKLESS_SIGNING_KEY=awskms:<key id>`. Remove the old variable or startup fails. Pass `-key URL` in place of `-kms KEY_ID` to `keys add` and `keys csr`. You can also use [Transit or a file](adr/0011-key-providers.md).
- To reach a private or shared network from production webhooks, set `INKLESS_WEBHOOK_PRIVATE=true`. The default blocks 10/8, 172.16/12, 192.168/16, fc00::/7 and 100.64/10. The AWS metadata address `fd00:ec2::254` stays blocked.
- Use `inkless blobs gc` to clean up unused files. S3 uploads now overwrite existing objects so reuploading a damaged file can repair it.
- Test servers refuse databases with published production keys. Production servers check the seal certificate's dates, permitted use and issuer at startup and reject CA certificates.

#### Changes for app developers

- Only opening the full document records `signer.viewed` in the default flow. A preview might show just one page.
- Only opened links count toward the 10-session limit. Session, code-send and failed-code counts start fresh after upgrading and reset after 24 hours without counted activity. A signer can recover from `423 signer_locked` and `429 too_many_sessions`.
- A retry can take over a stalled operation after five minutes. A busy verification service returns `429 verify_busy`.
- Use [`inkless api`](#cli) to get, list or revoke requests, download files and check failed deliveries.

### v0.1.0

- Use Go 1.27 for [the PDF libraries](adr/0001-pdf-signing-and-validation.md#version-pin).
- Send several `pdf` parts to `POST /v1/documents` as `multipart/form-data`. Inkless combines them in order. You can also use `client.UploadDocuments` or `inkless merge`.
- Choose [document storage](operations.md#document-storage) with `INKLESS_BLOB_URL`. The default is `file:blobs`. Use `s3://...` for several servers. Older rows still work after the automatic migration.
- Docker Compose sends test mail to Mailpit. In development, `INKLESS_SMTP_URL` can point to a relay without TLS on another host. Use TLS in production.

### v0.1.0-rc.2

- Opening a default link shows a button. Only its POST uses the link, so mail scanners can't use it up. After signing, **Continue** takes the signer to `return_url`. This keeps form submissions on the same origin.
- Handle `423 signer_locked`, `429 too_many_sessions`, `409 document_not_viewed`, `409 request_expired` when revoking after expiry, and `504 verify_timeout`. Verification uploads have a 64 MiB limit.
- Retry `409 conflict` with the same key. Each webhook's `request` and `sequence` now show the state at that event, even when several events arrive together.
- The verifier checks the seal key against the list at the timestamp. An unlisted key leaves the seal `indeterminate`, including rc.1 development keys. Certificates need `digitalSignature` or `contentCommitment`.
- `client.New` uses a 30-second timeout. Methods return `nil` on errors. The service builds packages, so `evidence` stopped exporting `Build`, `Assemble`, `SignJWS`, `SignKeyList`, `Link`, `NewManifest` and `WriteZip`.
- Development listens on `127.0.0.1:8080` by default. Set `INKLESS_TRUST_PROXY` to a boolean. Production requires HTTPS for timestamps and TLS for mail.

### v0.1.0-rc.1

- Use `inkless apps create` in place of `inkless app create`. The new group also includes `list`, `update`, `rotate-key` and `rotate-secret`. The database now holds settings for apps and keys. We removed `inkless keys dev-init`.
- We retired `INKLESS_ENV`, `INKLESS_KEYS_DIR`, `INKLESS_BASE_URL` and `INKLESS_SECRET` and introduced `INKLESS_PUBLIC_URL`, `INKLESS_KMS_KEY` and `INKLESS_SMTP_URL`. See the v0.2.0 notes for the later key rename.
- SQLite became the default. Choose `sqlite:`, `postgres://` or `mysql://` with `INKLESS_DATABASE_URL`. [Concurrent updates](adr/0009-storage-drivers.md) that keep losing a race return `409 conflict`.
- Retry checks include `Content-Type`. To correct a rejected media type, use a fresh key.
- Production uses [one P-256 key](adr/0008-one-kms-key.md). The [PDF seal](adr/0007-strict-pades.md) now uses `/SubFilter /ETSI.CAdES.detached` and omits `signing-time`. Earlier packages still verify.
