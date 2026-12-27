---
title: "Why signers can draw a signature"
description: "Design decision 0012: signers can draw a signature. Inkless saves it as coordinates in the signed event and draws it on the summary page."
---

# Why signers can draw a signature

Decision 0012 · Accepted 2026-12-12

Some people want to see their signature when they print a document. The signing page lets them draw, clear the pad or leave it empty when a drawing is optional. The public API can't submit a drawing on their behalf.

## What gets saved

When the signer agrees, Inkless saves a limited set of coordinates in the signed event. It draws those lines under the person's name on the summary before sealing the PDF. This keeps the original pages intact and avoids accepting image uploads or PDF instructions.

The default flow still works without JavaScript. [Assigned signature fields](../integration.md#placing-signatures) came later and require drawing. The mark alone can't prove identity. The consent and verification checks still apply.

## Who can see it

Anyone with the PDF can copy a mark. Anyone with the ZIP can reconstruct it. Give both files the same access and retention rules. The added field requires evidence format 2. New verifiers can still check older packages.
