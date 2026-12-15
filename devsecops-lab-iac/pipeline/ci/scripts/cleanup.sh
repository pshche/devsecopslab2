#!/usr/bin/env bash
set -euo pipefail
[ -f deploy.env ] && . deploy.env
if [ -n "${CONTAINER_NAME:-}" ]; then
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  echo "removed ${CONTAINER_NAME}"
fi
