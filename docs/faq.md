---
title: "Common questions about Inkless e-signatures"
description: "Answers about Inkless: what it is, what it costs, whether signatures are legally binding, PAdES and eIDAS, signer checks, storage, keys and offline verification."
---

# Common questions

## What is Inkless?

Inkless is an open-source e-signature server that you host yourself. Your app uploads a PDF and names the signers. Inkless shows each person the document on a signing page with your logo, colors and fonts, and records whether they sign or decline. It then seals the finished PDF, gets a timestamp and builds an evidence package that anyone with the right verification files can check offline.

## Is Inkless free?

Yes. Inkless uses the [Apache License 2.0](https://github.com/edgar4/inkless/blob/main/LICENSE) and charges no per-document fees. You pay for what you run it on: a server, an SMTP relay and, in production, a seal certificate and a timestamp service. You can host the key service, certificate authority, mail server and database yourself. See [what you need](production.md#what-you-need).

## Are signatures made with Inkless legally binding?

Inkless makes no claim about the legal effect of a signature. Whether an agreement is binding depends on the document and the law that applies to it, and software can't decide that.

Inkless gives you a record instead. It shows which document each person saw, how they were verified, the consent text they agreed to and when they signed. It can't tell who was sitting at the keyboard. See [what you can trust](threat-model.md).

## Does Inkless support PAdES and eIDAS?

Each finished PDF carries a PAdES baseline B-T seal: a CAdES signature with an RFC 3161 timestamp. The European Commission's DSS validator [reports it as `PAdES-BASELINE-T`](adr/0007-strict-pades.md). The seal doesn't include the certificate revocation records that B-LT adds.

Inkless works with the certificate authority and timestamp authority you choose. If you need a qualified seal or timestamp in the EU, choose providers that are qualified for them, and check the certificate and device requirements separately. A qualified certificate alone doesn't make a seal qualified. See [seal certificate](key-management.md#seal-certificate).

## How does Inkless check who is signing?

By default your app identifies the signed-in user and Inkless emails a six-digit code to the signer's address. You can also have Inkless [email each signer a link](integration.md#email-signers-their-links) or [reuse a login your app already verified](integration.md#reuse-a-verified-login-and-review). The evidence records which method succeeded.

Someone who controls both the session and the inbox can sign, so Inkless can't prove who was at the keyboard.

## Do signers need an account or a certificate?

No. A signer opens a link, reviews the PDF and agrees. They can draw their signature with a mouse, pen or finger. Inkless seals the PDF and signs the record on behalf of the service, so signers never manage a signing key.

## Can I check a signed document without the server?

Yes. The `inkless verify` command and the Go `verify` package work without a network connection. Give them `evidence.zip` and the operator's verification files. They run six checks and report `passed`, `failed` or `indeterminate`. With only the PDF, you can still check its seal. See [verify files offline](verification.md).

## Where does Inkless keep documents and data?

On your own servers. Signing records go in SQLite, PostgreSQL or MySQL. Documents go on disk or in S3. SQLite is the default and suits one server. To run several servers, use PostgreSQL or MySQL.

## Where are the signing keys kept?

In OpenBao or HashiCorp Vault Transit, in AWS KMS or in a key file. All use ECDSA P-256. OpenBao, Vault and AWS KMS can sign without giving Inkless the private key. See [manage signing keys](key-management.md).

## How do I add Inkless to my app?

Call the [HTTP API](api.md) from any language, or use the [Go client](https://pkg.go.dev/github.com/edgar4/inkless/client) or the [TypeScript client](https://github.com/edgar4/inkless/tree/main/clients/typescript). Upload a PDF and name the signers. Then let Inkless email them, or send them to a signing session from your app. Webhooks tell your app when the files are ready. Start with the [quick start](quickstart.md).

## Can the signing pages match my brand?

Yes. Each app has its own logo, colors, font and corner style, and Inkless uses them on every signing page. See [match your brand](integration.md#match-your-brand).

## Which PDFs can Inkless sign?

PDFs up to 20 MiB and 200 pages. Inkless rejects encrypted files and files that already carry a signature. To sign several PDFs together, upload them in order and Inkless combines them.

## How is Inkless different from DocuSign, Documenso, DocuSeal and OpenSign?

Those are complete products with their own interface for preparing and sending documents. Inkless is a server that sits behind your own app. Your app decides who signs, and the signing pages carry your brand. See [how Inkless compares](compare.md).

## Is the Inkless API stable?

Not yet. Before version 1, the API and evidence format may change. Check the [upgrade notes](integration.md#contract-changes) before updating.
