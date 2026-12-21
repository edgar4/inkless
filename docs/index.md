# Get started with Inkless

Let people sign PDFs from your app and keep the files on your own server. The signing pages carry your logo, colors and fonts. Anyone with the right verification files can check a signed document later, even if your server is offline.

![A tenant signing a lease on a page branded for Harbor & Pine Lettings](assets/screenshots/signing-page.png)

## Where to start

| I want to… | Start here |
| --- | --- |
| Sign a document in five minutes | [Follow the quick start](quickstart.md) |
| Add signing to my app | [Create a signing request](integration.md) |
| Make signing look like my product | [Set a logo, colors and font](integration.md#match-your-brand) |
| Set up a server | [Choose a key and set up HTTPS](production.md) |
| Check or back up a running server | [Run inkless doctor](operations.md#deployment) or [back up and restore](operations.md#back-up-and-restore) |
| Check a file someone sent me | [Verify a PDF or ZIP](verification.md) |
| Update an existing installation | [Read the upgrade notes](integration.md#contract-changes) |
| Understand the code | [Follow a request](architecture.md) or [browse design decisions](decisions.md) |

## Try signing a lease

With Go 1.27 or later, run this in a terminal. There's nothing to configure.

```bash
go install github.com/edgar4/inkless/cmd/inkless@latest
inkless dev
```

Open the link it prints to sign a sample lease. The email code appears in the terminal. The [quick start](quickstart.md) continues from here, and shows the same steps with Docker.

## How signing works in your app

Your app sends Inkless a PDF and the names and email addresses of the people who need to sign. Inkless can email each person a link, or your app can send them from its own pages. Each person enters an email code, opens the full document and chooses whether to sign.

Once everyone signs, Inkless seals the PDF and gets a timestamp. Your app receives a notification and can download both files.

[See the signing flow diagram](architecture.md#how-the-parts-fit-together)
