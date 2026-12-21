# Get started with Inkless

Let people sign PDFs from your app and keep the files on your own server. The signing pages carry your logo, colors and fonts. Anyone with the right verification files can check a signed document later, even if your server is offline.

![A tenant signing a lease on a page branded for Harbor & Pine Lettings](assets/screenshots/signing-page.png)

## Where to start

| I want to… | Start here |
| --- | --- |
| See a signed lease | [Run the example below](#try-signing-a-lease) |
| Add signing to my app | [Create a signing request](integration.md) |
| Make signing look like my product | [Set a logo, colors and font](integration.md#match-your-brand) |
| Set up a server | [Choose a key and set up HTTPS](production.md) |
| Check a file someone sent me | [Verify a PDF or ZIP](verification.md) |
| Update an existing installation | [Read the upgrade notes](integration.md#contract-changes) |
| Understand the code | [Follow a request](architecture.md) or [browse design decisions](decisions.md) |

## Try signing a lease

With Git and Go 1.27 or later, run this example in a terminal. It uses sample data and starts its own temporary server.

```bash
git clone https://github.com/edgar4/inkless.git
cd inkless
go run ./examples/e2e -out tmp/demo
```

The example signs a lease twice, first as the landlord and then as the tenant. It checks the completed files and prints `artifacts verified`.

Open `tmp/demo/final.pdf` and scroll to the last page. The signing summary shows who signed and when. The file next to it, `evidence.zip`, includes the original lease, the finished PDF and a record of what each person agreed to.

## How signing works in your app

Your app sends Inkless a PDF and the names and email addresses of the people who need to sign. By default, each person follows a link, enters an email code, opens the full document and chooses whether to sign.

Once everyone signs, Inkless seals the PDF and gets a timestamp. Your app receives a notification and can download both files.

[See the signing flow diagram](architecture.md#how-the-parts-fit-together)
