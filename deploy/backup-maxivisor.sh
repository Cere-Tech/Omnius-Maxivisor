#!/usr/bin/env bash
# Backup Maxivisor state: user DB, signing key, local secret, SMTP
# settings. The tarball contains SECRETS — store it encrypted/off-host,
# never in a public repo or chat.
set -euo pipefail
APP_DIR="${1:-/srv/maxivisor}"
OUT_DIR="${2:-/srv/maxivisor-backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT_DIR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# Consistent SQLite snapshot even while running.
python3 - "$APP_DIR/data/maxivisor.sqlite3" "$TMP/maxivisor.sqlite3" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1]); dst = sqlite3.connect(sys.argv[2])
src.backup(dst); dst.close(); src.close()
PY
for f in signing-key.bin local-secret.bin smtp-settings.json; do
  [ -f "$APP_DIR/data/$f" ] && cp "$APP_DIR/data/$f" "$TMP/"
done
tar -czf "$OUT_DIR/maxivisor-backup-$STAMP.tar.gz" -C "$TMP" .
chmod 600 "$OUT_DIR/maxivisor-backup-$STAMP.tar.gz"
sha256sum "$OUT_DIR/maxivisor-backup-$STAMP.tar.gz" \
  > "$OUT_DIR/maxivisor-backup-$STAMP.tar.gz.sha256"
echo "Backup written: $OUT_DIR/maxivisor-backup-$STAMP.tar.gz"
echo "Contains secrets. Move it off-host, encrypted."
