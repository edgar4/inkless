# Quick start

Get a document signed on your own computer in five minutes. You need Go 1.27 or later, or Docker. There's nothing to configure.

## 1. Start Inkless

```bash
go install github.com/edgar4/inkless/cmd/inkless@latest
inkless dev
```

Or run the Docker image:

```bash
docker run --rm -p 127.0.0.1:8080:8080 -v inkless:/data ghcr.io/edgar4/inkless:v0.5.0 dev
```

`inkless dev` starts a server at `http://localhost:8080` and creates an app for you. It prints:

- a link to sign a sample lease
- your app's API key and other settings, also saved in `.inkless/dev.env`

Inkless keeps everything in the `.inkless` folder, which Git ignores. It uses test keys, so use it only for development. When you restart it, you keep the same app and key.

## 2. Sign the sample lease

Open the link and press **Get started**. Inkless emails a code to confirm it's you. In development, the code appears in the terminal instead of an inbox. Read the lease, draw your signature and sign.

## 3. Send your own PDF

Inkless can email each signer a link when it's their turn. Your app makes three calls: upload, create and issue. In another terminal, in the same folder, run this with [curl](https://curl.se) and [jq](https://jqlang.org):

```bash
URL=$(grep -m1 '^INKLESS_API_URL=' .inkless/dev.env | cut -d= -f2-)
AUTH="Authorization: Bearer $(grep -m1 '^INKLESS_API_KEY=' .inkless/dev.env | cut -d= -f2-)"

doc=$(curl -sS --fail-with-body "$URL/v1/documents" -H "$AUTH" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/pdf" -H "X-Expected-SHA256: $(shasum -a 256 contract.pdf | cut -d' ' -f1)" \
  --data-binary @contract.pdf | jq -r .id)

req=$(curl -sS --fail-with-body "$URL/v1/signing-requests" -H "$AUTH" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{"document_id": "'"$doc"'", "invite_by_email": true, "signers": [{"ref": "signer-1", "name": "Sam Sample", "email": "sam@example.test"}]}' | jq -r .id)

curl -sS --fail-with-body -X POST "$URL/v1/signing-requests/$req/issue" -H "$AUTH" -H "Idempotency-Key: $(uuidgen)"
```

The same steps are in [`examples/curl/send.sh`](https://github.com/edgar4/inkless/blob/main/examples/curl/send.sh). In development, Inkless prints the email's link in the terminal. Open it to sign as Sam.

Check on the request and download the signed files:

```bash
inkless api get "$req"
inkless api artifact -out final.pdf "$req" final.pdf
inkless api artifact -out evidence.zip "$req" evidence.zip
```

The `inkless` and Go client commands read `.inkless/dev.env` themselves, so they need no setup.

## 4. Sign inside your app

If signers already log in to your app, send them straight to the signing page instead of emailing them. The [Go example](https://github.com/edgar4/inkless/blob/main/examples/client/main.go) does this from start to finish. It runs a tiny app on `http://localhost:3000`, prints a signing link and saves the files once you've signed.

```bash
git clone https://github.com/edgar4/inkless.git && cd inkless
inkless dev
```

In a second terminal in the same folder:

```bash
go run ./examples/client
```

To get webhooks too, start Inkless with `inkless dev -webhook-url http://localhost:3000/webhooks`. The webhook secret is in `.inkless/dev.env`. For a receiver you can take to production, see [`examples/receiver`](https://github.com/edgar4/inkless/blob/main/examples/receiver/main.go).

## What you can leave out

Every request setting has a default. Set one only when you need something different.

| Setting | Default |
| --- | --- |
| `routing` | `parallel`: anyone can sign first |
| `order` | the signer's place in the list |
| `expires_at` | 30 days from now |
| `assurance` | `email_code`: each signer confirms their email with a code |
| `consent_version` | `v1` |
| `locale` | `en` |
| `invite_by_email` | `false`: your app sends signers to Inkless |

## Using Docker

If your app runs on your computer and Inkless runs in Docker:

- Copy the settings `inkless dev` prints into your app's environment. The `.inkless` folder is inside the container's volume.
- Send webhooks to `http://host.docker.internal:3000/webhooks`. On Linux, add `--add-host=host.docker.internal:host-gateway` to `docker run`.
- Keep `127.0.0.1:` in `-p`. Without it, Docker makes the server reachable from your whole network.

To read the emails Inkless sends, run `docker compose up` from the repository instead and open [Mailpit](http://localhost:8025).

## Next steps

- [Match your brand](integration.md#match-your-brand). For the dev app, run `inkless apps update -logo logo.svg -color "#2d6a4f"`.
- [Connect your app](integration.md) for retries, webhooks and signature placement.
- [Run Inkless on a server](production.md) with real keys, email and HTTPS.
