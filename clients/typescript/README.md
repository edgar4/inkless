# inkless-client

TypeScript client for [Inkless](https://github.com/edgar4/inkless), for Node.js 20.3 or later. It has no runtime dependencies. Types are generated from the OpenAPI description.

```bash
npm install inkless-client
```

```ts
import { readFile } from "node:fs/promises";
import { Inkless } from "inkless-client";

const inkless = Inkless.fromEnv(); // INKLESS_API_URL and INKLESS_API_KEY, or what `inkless dev` wrote

const request = await inkless.startSigning(
  await readFile("lease.pdf"),
  { signers: [{ ref: "tenant", name: "Sam Sample", email: "sam@example.test" }], invite_by_email: true },
  "lease-1042-v1",
);
await inkless.waitForArtifacts(request.id);
const pdf = await inkless.artifact(request.id, "final.pdf");
```

`startSigning` uploads, creates and issues in one call. Calling it again with the same key and arguments resumes after a crash. Errors are `InklessError` with `status`, `code` and, for common mistakes, a `hint`. Every request times out after 30 seconds.

`uploadDocuments([a, b])` merges several PDFs, in order, into one document. To place drawn signatures, pass `signature_fields` to `createSigningRequest` or `startSigning`.

## Webhooks

Pass the raw body, before parsing:

```ts
import { verifyWebhook } from "inkless-client";

const event = verifyWebhook([process.env.INKLESS_WEBHOOK_SECRET!], req.headers, rawBody);
```

Save `event.request` only when `event.sequence` is higher than the one you saved for that request. Duplicates and late arrivals then change nothing. See the [integration guide](https://edgar4.github.io/inkless/integration/#webhooks).

## Develop

```bash
npm install
npm run generate   # after changing api/openapi.yaml
npm test           # builds Inkless with Go and runs against inkless dev
```
