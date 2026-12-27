---
title: "Why the signing page opens the full PDF"
description: "Design decision 0006: the signing page uses the browser's PDF viewer, single-use links and short sessions, and the default flow works without JavaScript."
---

# Why the signing page opens the full PDF

Decision 0006 · Accepted 2026-11-28

Some browsers show only the first page in a preview. Others show nothing. Inkless uses the browser's PDF viewer and offers a link to open the full document in a separate tab. Adding PDF.js would bring another parser and a large script.

## What happens in the default flow

1. The signer opens `/s/{token}`. Using the link once starts a 30-minute session with an HttpOnly, SameSite=Lax cookie scoped to `/c`. The URL contains no personal details or document data. An emailed invitation (`/i/{token}`) works the same way, but each use starts a new session until the signer finishes; its token holds the request and signer IDs with their HMAC.
2. The browser requests the stored bytes from `/c/document.pdf`. Opening the full file (`Sec-Fetch-Dest: document`) records `signer.viewed`.
3. Each form sends a session-specific value to prevent forged submissions. Repeating a sign or decline submission returns the original result.
4. After the last person signs, Inkless adds the summary and seal in one update. [Optional drawings](0012-printed-signatures.md) come from the recorded events.

The original email flow works without JavaScript when no drawing is required. [Assigned fields and app login](../integration.md) have different requirements.

## What the page can load

Inkless serves HTML in the app's [theme](../integration.md#match-your-brand). Only the operator sets a theme, through the command line. Inkless validates every value before it reaches the stylesheet and serves the logo from its own origin at `/c/logo`, with `nosniff` and a sandboxing CSP so an SVG can't run scripts. The page uses `default-src 'none'`, allows images, scripts and styles only from the same origin and sets `frame-ancestors 'none'`, `no-store` and `no-referrer`.
