#!/usr/bin/env bash
set -euo pipefail
CONFIG="${SEMGREP_CONFIG:-security/tools/semgrep/semgrep.yml}"
REPORT="artifacts/sast/raw.json"
mkdir -p artifacts/sast
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ] && [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
  export SEMGREP_BASELINE_COMMIT="${CI_MERGE_REQUEST_DIFF_BASE_SHA}"
fi
set +e
semgrep scan --config="${CONFIG}" --json --output="${REPORT}" --metrics=off --quiet
RC=$?
set -e
if [ "${RC}" -le 1 ]; then exit 0; fi
echo "semgrep: ошибка инструмента (exit ${RC})"; exit 1
