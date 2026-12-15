#!/usr/bin/env bash
set -euo pipefail
DIGEST_FILE="artifacts/image/digest.txt"
[ -f "${DIGEST_FILE}" ] || { echo "deploy: no digest"; exit 1; }
IMAGE_REF=$(cat "${DIGEST_FILE}")
APP_VERSION="${CI_COMMIT_SHORT_SHA}"
CONTAINER_NAME="lab-app-${CI_PIPELINE_IID}"
HOST_PORT=$((18000 + (CI_PIPELINE_IID % 1000)))
TARGET_URL="http://127.0.0.1:${HOST_PORT}"
docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
docker run -d --name "${CONTAINER_NAME}" -p "${HOST_PORT}:8000" -e APP_VERSION="${APP_VERSION}" "${IMAGE_REF}"
READY=0
for i in $(seq 1 60); do
  BODY=$(curl -fsS "${TARGET_URL}/health" 2>/dev/null || true)
  if echo "${BODY}" | grep -q "\"status\":\"ok\""; then
    RV=$(echo "${BODY}" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
    if [ "${RV}" = "${APP_VERSION}" ]; then READY=1; break; fi
  fi
  sleep 1
done
if [ "${READY}" -ne 1 ]; then docker logs "${CONTAINER_NAME}" >&2 || true; exit 1; fi
cat > deploy.env <<EOF
DAST_TARGET_URL=${TARGET_URL}
APP_VERSION=${APP_VERSION}
CONTAINER_NAME=${CONTAINER_NAME}
EOF
echo "deployed, version=${APP_VERSION}"
