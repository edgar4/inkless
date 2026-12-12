# ADR 0006: Server-rendered ceremony with the browser's PDF viewer

Status: accepted, date 2026-11-28

## Decision

- Ceremony pages are server-rendered HTML with an optional same-origin drawing pad. Signing works without JavaScript. Drawn strokes are stored in the signed event and printed next to that signer on the sealed summary. CSP `default-src 'none'`, same-origin scripts and styles only, `frame-ancestors 'none'`, `no-store`, `no-referrer`.
- The document is shown in the browser's built-in PDF viewer, framed from `/c/document.pdf`, which serves the exact stored bytes. PDF.js would add a large script dependency and its own parser surface for no gain in what the signer sees.
- The session link (`/s/{token}`) opens once and swaps itself for an HttpOnly, SameSite=Lax cookie scoped to `/c`, valid 30 minutes. URLs carry no document or personal data.
- Every form posts a per-session nonce. It doubles as CSRF token and as the idempotency key for sign and decline, so a retried submit returns the first outcome.
- The signing summary page and the seal are written in one incremental update, after the last signature, from the recorded events.

## Consequences

- Mobile browsers without an inline PDF viewer show a link instead; the "open in new tab" link covers them.
- Browsers may render none or only the first page of a framed PDF, so the frame is a preview. Signing requires the full document opened in its own tab (`Sec-Fetch-Dest: document`), which records `signer.viewed`.
- The application logo is not shown yet (name and colour are). A logo needs an upload path and image validation; deferred.
