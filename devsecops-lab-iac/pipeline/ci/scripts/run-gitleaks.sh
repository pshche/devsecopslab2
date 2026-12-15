#!/usr/bin/env bash
set -euo pipefail
CONFIG="${GITLEAKS_CONFIG:-security/tools/gitleaks/gitleaks.toml}"
REPORT="artifacts/secrets/raw.json"
mkdir -p artifacts/secrets
LOG_OPTS=""
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ] && [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
  LOG_OPTS="--log-opts=${CI_MERGE_REQUEST_DIFF_BASE_SHA}..${CI_COMMIT_SHA}"
fi
set +e
gitleaks detect --source="." --config="${CONFIG}" --redact \
  --report-format=json --report-path="${REPORT}" --verbose \
  --exit-code=0 ${LOG_OPTS}
RC=$?
set -e
if [ "${RC}" -eq 2 ]; then echo "gitleaks: ошибка инструмента"; exit 1; fi
exit 0
