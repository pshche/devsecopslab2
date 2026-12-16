#!/usr/bin/env bash
set -euo pipefail

REPORT="artifacts/sast/raw.json"
mkdir -p artifacts/sast

set +e
semgrep scan \
  --config=security/tools/semgrep/rules/fastapi-cookie-no-httponly.yaml \
  --config=security/tools/semgrep/rules/fastapi-cookie-no-secure.yaml \
  --config=security/tools/semgrep/rules/jinja2-autoescape-false.yaml \
  --json --output="${REPORT}" --metrics=off \
  .
RC=$?
set -e

if [ "${RC}" -le 1 ]; then exit 0; fi
echo "semgrep: ошибка инструмента (exit ${RC})"; exit 1