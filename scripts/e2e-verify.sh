#!/bin/sh
# =============================================================================
# e2e-verify.sh - LSFTP golden-path end-to-end verification (defensive only).
#
# Brings up ca/db/server, then drives the legitimate CLI client through:
#   register -> login -> upload (24 chunks) -> ls -> download -> SHA-256 compare.
# No attack traffic is generated; negative security cases live in the JUnit
# suite (lsftp-server src/test). Run from any POSIX shell with Docker access:
#   sh scripts/e2e-verify.sh
# =============================================================================
set -eu
cd "$(dirname "$0")/.."

PROJECT_DIR=$(pwd)
SEED_DIR="$PROJECT_DIR/.e2e"
FILE_NAME="sample-1.5mb.bin"
USER="e2e_alice"
PASS="E2ePass123"

echo "== [1/6] start ca + db =="
docker compose up -d ca db
i=0
until [ "$(docker compose ps db --format '{{.Health}}')" = "healthy" ]; do
  i=$((i+1)); [ "$i" -ge 60 ] && { echo "FAIL: db not healthy"; exit 1; }
  sleep 2
done

echo "== [2/6] start server, wait for TLS startup =="
docker compose up -d server
i=0
until docker compose logs server 2>&1 | grep -q "Started LsftpServerApplication"; do
  i=$((i+1)); [ "$i" -ge 60 ] && { echo "FAIL: server did not start"; docker compose logs server | tail -30; exit 1; }
  sleep 2
done
echo "server is up"

echo "== [3/6] seed test file into client-a volume =="
mkdir -p "$SEED_DIR"
if [ ! -f "$SEED_DIR/$FILE_NAME" ]; then
  openssl rand -out "$SEED_DIR/$FILE_NAME" 1572864
fi
# The seed is random per run, so the expected digest must come from the seed
# itself rather than a fixed constant.
EXPECT_SHA=$(sha256sum "$SEED_DIR/$FILE_NAME" | awk '{print $1}')
MSYS_NO_PATHCONV=1 docker run --rm -i -v lsftp_client-a-data:/data alpine:3.20 \
  sh -c "cat > /data/$FILE_NAME && chown -R 10001:10001 /data" < "$SEED_DIR/$FILE_NAME"

echo "== [4/6] client-a: register/login/upload (exit waits for completion) =="
printf 'register %s %s\nlogin %s %s\nupload /data/%s\ntasks\nexit\n' \
  "$USER" "$PASS" "$USER" "$PASS" "$FILE_NAME" \
  | docker compose run --rm -T client-a 2>&1

echo "== [5/6] client-a: ls -> fileId, then download =="
OUT=$(printf 'login %s %s\nls\nexit\n' "$USER" "$PASS" \
  | docker compose run --rm -T client-a 2>&1)
echo "$OUT"
FILE_ID=$(echo "$OUT" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
[ -n "$FILE_ID" ] || { echo "FAIL: no fileId in catalog"; exit 1; }
echo "uploaded fileId=$FILE_ID"
printf 'login %s %s\ndownload %s /data/out\ntasks\nexit\n' "$USER" "$PASS" "$FILE_ID" \
  | docker compose run --rm -T client-a 2>&1

echo "== [6/6] SHA-256 compare =="
ACTUAL=$(MSYS_NO_PATHCONV=1 docker run --rm -v lsftp_client-a-data:/data alpine:3.20 \
  sha256sum "/data/out/$FILE_NAME" | awk '{print $1}')
echo "expected: $EXPECT_SHA"
echo "actual:   $ACTUAL"
if [ "$ACTUAL" = "$EXPECT_SHA" ]; then
  echo "E2E PASS: upload/download round-trip integrity verified"
else
  echo "E2E FAIL: hash mismatch"; exit 1
fi