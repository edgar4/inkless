#!/usr/bin/env bash
# Backs up the database and documents together into one archive. Inkless
# stops for the few seconds the copy takes, so the two always match.
# Usage: ./backup.sh [FILE]  (default: backups/inkless-TIME.tar.gz)
set -euo pipefail
cd "$(dirname "$0")"
out=${1:-backups/inkless-$(date -u +%Y%m%dT%H%M%SZ).tar.gz}
mkdir -p "$(dirname "$out")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; docker compose start inkless >/dev/null' EXIT
docker compose stop inkless >/dev/null
if docker compose config --services | grep -qx postgres; then
  docker compose up -d --wait postgres >/dev/null 2>&1
  docker compose exec -T postgres pg_dump -U inkless -Fc inkless > "$tmp/postgres.dump"
fi
docker run --rm --volumes-from "$(docker compose ps -aq inkless)" -v "$tmp:/backup" alpine:3 tar cf /backup/data.tar -C /data .
part=$(mktemp "$(dirname "$out")/.backup-XXXXXX")
tar czf "$part" -C "$tmp" . && mv "$part" "$out" || { rm -f "$part"; exit 1; }
echo "$out"
