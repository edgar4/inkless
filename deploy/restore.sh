#!/usr/bin/env bash
# Replaces the database and documents with a backup made by backup.sh, then
# starts Inkless and runs inkless doctor. It first checks the backup and
# saves the current data to backups/pre-restore-TIME.tar.gz.
# Usage: ./restore.sh FILE
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 FILE" >&2; exit 2; }
in=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar xzf "$in" -C "$tmp"
[ "$(tar tf "$tmp/data.tar" | grep -cvx '\./')" -gt 0 ] || { echo "restore: $1 has no data" >&2; exit 1; }
postgres=$(docker compose config --services | grep -cx postgres || true)
if [ "$postgres" = 1 ] && [ ! -f "$tmp/postgres.dump" ]; then
  echo "restore: compose uses PostgreSQL but $1 has no postgres.dump" >&2; exit 1
fi
if [ "$postgres" = 0 ] && [ -f "$tmp/postgres.dump" ]; then
  echo "restore: $1 is a PostgreSQL backup; set COMPOSE_FILE to include compose.postgres.yaml" >&2; exit 1
fi
docker compose create inkless >/dev/null 2>&1
saved=$(./backup.sh "backups/pre-restore-$(date -u +%Y%m%dT%H%M%SZ).tar.gz")
echo "saved the current data in $saved"
docker compose stop inkless >/dev/null
docker run --rm --volumes-from "$(docker compose ps -aq inkless)" -v "$tmp:/backup:ro" alpine:3 \
  sh -c 'find /data -mindepth 1 -delete && tar xf /backup/data.tar -C /data'
if [ "$postgres" = 1 ]; then
  docker compose up -d --wait postgres
  docker compose exec -T postgres pg_restore -U inkless -d inkless --clean --if-exists --single-transaction --exit-on-error < "$tmp/postgres.dump"
fi
docker compose up -d --wait inkless
docker compose exec inkless /inkless doctor
