#!/usr/bin/env bash
# Sends a PDF for signing with curl and jq. Inkless emails the signer a link.
# Usage: send.sh FILE.pdf NAME EMAIL
set -euo pipefail
dev() { grep -m1 "^$1=" .inkless/dev.env 2>/dev/null | cut -d= -f2-; }
if [ -z "${INKLESS_API_URL:-}${INKLESS_API_KEY:-}" ]; then
  INKLESS_API_URL=$(dev INKLESS_API_URL) INKLESS_API_KEY=$(dev INKLESS_API_KEY)
fi
URL=${INKLESS_API_URL:-http://127.0.0.1:8080}
AUTH="Authorization: Bearer $INKLESS_API_KEY"

doc=$(curl -sS --fail-with-body "$URL/v1/documents" -H "$AUTH" -H "Idempotency-Key: $(uuidgen)" \
  -H "Content-Type: application/pdf" -H "X-Expected-SHA256: $(shasum -a 256 "$1" | cut -d' ' -f1)" \
  --data-binary @"$1" | jq -r .id)

req=$(jq -n --arg doc "$doc" --arg name "$2" --arg email "$3" \
  '{document_id: $doc, invite_by_email: true, signers: [{ref: "signer-1", name: $name, email: $email}]}' |
  curl -sS --fail-with-body "$URL/v1/signing-requests" -H "$AUTH" -H "Idempotency-Key: $(uuidgen)" \
    -H "Content-Type: application/json" --data-binary @- | jq -r .id)

curl -sS --fail-with-body -X POST "$URL/v1/signing-requests/$req/issue" -H "$AUTH" -H "Idempotency-Key: $(uuidgen)" >/dev/null
echo "$req"
