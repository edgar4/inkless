# Get started with Inkless

Let people sign PDFs from your app and keep the files on your own server. Anyone with the right verification files can check a signed document later, even if your server is offline.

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

Your app sends Inkless a PDF and the names and email addresses of the people who need to sign. Each person follows a link, enters an email code, opens the full document and chooses whether to sign.

Once everyone signs, Inkless seals the PDF and gets a timestamp. Your app receives a notification and can download both files.

[See the signing flow diagram](architecture.md#how-the-parts-fit-together)

## What would you like to do?

- [Connect your app](integration.md) to create signing links and receive updates.
- [Choose where signatures appear](integration.md#placing-signatures) on the PDF.
- [Set up a production server](production.md) with your own keys, email and storage.
- [Check a signed document](verification.md) and understand the result.
