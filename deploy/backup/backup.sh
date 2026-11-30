#!/bin/sh
# Encrypted, rotated PostgreSQL backups. The dump contains only ciphertext + metadata, but it is still
# encrypted at rest with age (recipient public key; the private key is kept offline).
set -eu
: "${BACKUP_AGE_RECIPIENT:?set BACKUP_AGE_RECIPIENT (age public key)}"
INTERVAL="${BACKUP_INTERVAL_SECONDS:-86400}"
KEEP="${BACKUP_KEEP:-14}"
mkdir -p /backups
while true; do
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="/backups/denpass-$ts.sql.gz.age"
  if pg_dump --no-owner --format=plain | gzip -9 | age -r "$BACKUP_AGE_RECIPIENT" > "$out.tmp"; then
    mv "$out.tmp" "$out"; echo "{\"msg\":\"backup ok\",\"file\":\"$out\",\"bytes\":$(stat -c %s "$out")}"
  else
    rm -f "$out.tmp"; echo '{"msg":"backup FAILED","level":"ERROR"}' >&2
  fi
  ls -1t /backups/denpass-*.age 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
  sleep "$INTERVAL"
done
