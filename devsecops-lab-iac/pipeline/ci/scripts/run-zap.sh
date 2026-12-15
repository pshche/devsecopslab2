#!/usr/bin/env bash
set -euo pipefail
[ -n "${DAST_TARGET_URL:-}" ] || { echo "no DAST_TARGET_URL"; exit 1; }
mkdir -p artifacts/dast
CID=$(docker create --network host ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "${DAST_TARGET_URL}" -J zap.json -r zap.html -m 2 -T 5)
set +e
timeout 300 docker start -a "$CID"; RC=$?
set -e
docker cp "$CID:/zap/wrk/zap.json" artifacts/dast/zap.json 2>/dev/null || true
docker cp "$CID:/zap/wrk/zap.html" artifacts/dast/zap.html 2>/dev/null || true
docker rm "$CID" >/dev/null 2>&1 || true
[ -f artifacts/dast/zap.json ] || { echo "zap: no report (exit ${RC})"; exit 1; }
[ "${RC}" -eq 3 ] && { echo "zap: tool error"; exit 1; }
echo "zap: ok (exit ${RC})"
