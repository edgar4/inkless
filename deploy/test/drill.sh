#!/usr/bin/env bash
# Recovery drill: starts the templates, creates a request, backs up, deletes
# every volume, restores and checks the request and its PDF are back.
# Usage: deploy/test/drill.sh sqlite|postgres  (uses image $INKLESS_IMAGE, default inkless:dev)
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=inkless-drill COMPOSE_FILE=compose.yaml:test/dev.yaml
[ "${1:-sqlite}" = postgres ] && COMPOSE_FILE=compose.yaml:compose.postgres.yaml:test/dev.yaml
set -a && . test/drill.env && set +a
[ -d keys ] || { mkdir keys && made_keys=1; }
trap 'docker compose down -v >/dev/null 2>&1; rm -f backups/drill.tar.gz; rmdir backups 2>/dev/null; [ -z "${made_keys:-}" ] || rmdir keys' EXIT
docker compose up -d --wait inkless
key=$(docker compose logs inkless | grep -o 'INKLESS_API_KEY=[^ ]*' | head -1 | cut -d= -f2)
export INKLESS_API_URL=http://127.0.0.1:18480 INKLESS_API_KEY=$key
req=$(../examples/curl/send.sh ../cmd/inkless/sample.pdf "Drill Signer" drill@example.test)
doc=$(curl -sSf "$INKLESS_API_URL/v1/signing-requests/$req" -H "Authorization: Bearer $key" | jq -r .document.sha256)
backup=$(./backup.sh backups/drill.tar.gz)
saved=$(./restore.sh "$backup" | sed -n 's/^saved the current data in //p')
[ -s "$saved" ] || { echo "drill failed: restore over a running server saved no backup first" >&2; exit 1; }
rm -f "$saved"
docker compose down -v
saved=$(./restore.sh "$backup" | tee /dev/stderr | sed -n 's/^saved the current data in //p')
rm -f "$saved"
got=$(curl -sSf "$INKLESS_API_URL/v1/signing-requests/$req" -H "Authorization: Bearer $key" | jq -r '.state + " " + .document.sha256')
[ "$got" = "issued $doc" ] || { echo "drill failed: got '$got', want 'issued $doc'" >&2; exit 1; }
sum=$(docker run --rm --volumes-from "$(docker compose ps -aq inkless)" alpine:3 \
  sh -c 'find /data -path "*/sha256/$1" -exec sha256sum {} +' - "$doc" | cut -d' ' -f1)
[ "$sum" = "$doc" ] || { echo "drill failed: the restored PDF's SHA-256 is '$sum', want '$doc'" >&2; exit 1; }
echo "drill passed: request $req restored"
