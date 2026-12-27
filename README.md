# Inkless

[![Go Reference](https://pkg.go.dev/badge/github.com/edgar4/inkless.svg)](https://pkg.go.dev/github.com/edgar4/inkless)
[![ci](https://github.com/edgar4/inkless/actions/workflows/ci.yml/badge.svg)](https://github.com/edgar4/inkless/actions/workflows/ci.yml)

**Open-source e-signatures that look like your product.** Add PDF signing to your app, run it on your own server and keep every signed document. Signers see your logo, colors and fonts, not someone else's brand.

[Documentation](https://edgar4.github.io/inkless/) · [Quick start](#quick-start) · [Signing flow diagram](docs/architecture.md#how-the-parts-fit-together)

![A tenant signing a lease on a Harbor & Pine Lettings page, with the company's logo, green buttons and serif font](docs/assets/screenshots/signing-page.webp)

## Quick start

```bash
go install github.com/edgar4/inkless/cmd/inkless@latest
inkless dev
```

Or run `docker run --rm -p 127.0.0.1:8080:8080 -v inkless:/data ghcr.io/edgar4/inkless:v0.6.0 dev`.

There's nothing to configure. `inkless dev` creates an app for you, saves its API key in `.inkless/dev.env` and prints a link to sign a sample lease. Email codes appear in the terminal. It uses test keys, so keep it for development.

The [quick start guide](docs/quickstart.md) then shows you how to send your own PDF and sign from your app.

## Why Inkless

- **Your brand.** Give each app its own logo, colors, font and corner style. Signing pages work on phones and tablets, and people can sign with a finger. [See the options](docs/integration.md#match-your-brand).
- **Your server, your files.** Run one Go binary or the Docker image. Store data in SQLite, PostgreSQL or MySQL and documents on disk or in S3. You pay no per-document fees, and documents stay on your servers.
- **Proof you can check later.** Every finished PDF is sealed and timestamped and comes with an evidence package. Anyone with the verification files can check it offline, even after your server is gone.
- **A small API.** Upload a PDF, name the signers and let Inkless email them, or send them from your app. Every other setting has a sensible default. Use the [Go client](https://pkg.go.dev/github.com/edgar4/inkless/client) or call the [HTTP API](api/openapi.yaml) from any language.

The same signing step with the default look, a light brand and a dark brand:

![Signing pages for three apps: the default look, a light green brand and a dark brand](docs/assets/screenshots/themes.webp)

## How signing works

Imagine a landlord and a tenant signing a lease.

1. Your app sends Inkless the lease and both people's names and email addresses. You can have them sign in order or let either person go first.
2. Each person follows a link from your app or from an email Inkless sends. They enter a code they receive by email and open the full lease. They can sign or decline.
3. Once both have signed, Inkless adds a signing summary, seals the PDF and gets a timestamp. Your app can download two files.

| File | What's inside |
| --- | --- |
| `final.pdf` | The lease with a summary showing who signed and when. |
| `evidence.zip` | The signed PDF and a record of how each person was verified, what they agreed to and when they signed. |

In the finished lease, each signature sits on its line, and the summary page lists who signed, when and how they were verified.

<img src="docs/assets/screenshots/signed-pdf.png" width="560" alt="The signed lease with both signatures on their lines, followed by the signing summary page">

People can draw their signature with a mouse, pen or finger. If you [choose where signatures go](docs/integration.md#placing-signatures), each person draws once and Inkless fills in all their spots. Otherwise, drawing is optional.

If your app already verifies people and shows them the full PDF, you can [reuse those steps](docs/integration.md#reuse-a-verified-login-and-review).

## Connect your app

1. Upload the PDF with `POST /v1/documents`.
2. Create a request with the signers' names and email addresses, then issue it.
3. Set `"invite_by_email": true` and Inkless emails each signer a link. Or, if signers log in to your app, create a signing session and send them to it.
4. When the request completes, download `final.pdf` and `evidence.zip`.

Use the [Go client](client) or the [TypeScript client](clients/typescript), or call the HTTP API directly. The [Go example](examples/client/main.go) and the [curl example](examples/curl/send.sh) run against `inkless dev` without any setup. The [webhook receiver](examples/receiver/main.go) shows the production pattern: durable, safe with duplicates and late events, and catching up on missed ones. The [integration guide](docs/integration.md) covers retries, webhooks and where signatures go.

Make the signing pages match your product. Every setting is optional, and anything you leave out keeps a clean default.

```bash
inkless apps update -logo logo.svg -color "#2d6a4f" -font "Inter, Helvetica Neue" -radius 6
```

Without an app ID, the command changes the app `inkless dev` created.

To sign several PDFs together, upload them in order or combine them locally with `inkless merge -out lease.pdf agreement.pdf appendix.pdf`.

## Check a signed document offline

You can check the seal on a PDF by itself. To check the signing history too, keep the evidence package and [get the verification files](docs/verification.md#trust-inputs) separately from the server operator.

Try this with the sample package included in the repository.

```bash
inkless verify -root "$(cat testdata/fixture/root.txt)" -seal-ca testdata/fixture/seal-ca.pem \
  -tsa-ca testdata/fixture/tsa-ca.pem testdata/fixture/evidence.zip
```

A `passed` result means the final PDF contains the original document the signers saw, the sealed files are unchanged and the timestamp confirms the evidence existed by that time. An `indeterminate` result means Inkless couldn't complete every check.

Inkless seals the PDF. The signing record shows how each person was verified and when they agreed to sign. It can't tell you who was at the keyboard or authenticate handwriting. Inkless makes no claim about the legal effect of a signature. See [what verification checks](docs/verification.md) and [what it can't prove](docs/threat-model.md).

## Run Inkless on your own server

The [production guide](docs/production.md) walks you through HTTPS, email delivery, signing keys and timestamps. You can keep documents on disk or use S3, and choose SQLite, PostgreSQL or MySQL. The [deployment templates](deploy) run Inkless behind Caddy with one `docker compose up`, and `inkless doctor` checks every part of the setup.

- [Run the published Docker image](docs/operations.md#docker)
- [Back up and restore](docs/operations.md#back-up-and-restore), tested in CI by a recovery drill
- [Configure storage and retention](docs/operations.md)
- [Set up and rotate signing keys](docs/key-management.md)
- [See how the PAdES seal works](docs/adr/0007-strict-pades.md) and [explore the evidence package](docs/evidence-format.md)
- [Explore the architecture](docs/architecture.md) and [design decisions](docs/adr)

Before v1, the API and evidence format may change. Check the [upgrade notes](docs/integration.md#contract-changes) before updating. If you're upgrading from before v0.2.0, update verifiers first.

[Contribute](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md) · [Apache 2.0 license](LICENSE)
