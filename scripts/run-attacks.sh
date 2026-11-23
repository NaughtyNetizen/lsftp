#!/bin/sh
# =============================================================================
# run-attacks.sh - bring the defensive stack up and run the attacker suite.
#
#   1. build + start ca / db / server (the five-node defensive topology)
#   2. run the attacker container (profile "attack") against server:8443
#   3. the report lands in attacker/output/attack_report.txt
#
# Exit code: the attacker suite's own code (0 = every attack blocked).
# Requires Docker with Compose v2. Run from anywhere inside the repo.
# =============================================================================
set -eu

cd "$(dirname "$0")/.."

echo "== [1/3] build and start ca + db + server =="
docker compose up -d --build ca db server

echo "== [2/3] run the attack simulation suite =="
set +e
docker compose --profile attack run --rm -T attacker
STATUS=$?
set -e

echo "== [3/3] attack report =="
if [ -f attacker/output/attack_report.txt ]; then
  cat attacker/output/attack_report.txt
else
  echo "no report produced (attacker did not start?)"
fi

exit "$STATUS"
