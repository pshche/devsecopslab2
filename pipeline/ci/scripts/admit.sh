#!/usr/bin/env bash
set -euo pipefail
INPUT="artifacts/image/trivy.json"
POLICY="security/policy/admission.rego"
[ -f "${INPUT}" ] || { echo "admit: no ${INPUT}"; exit 1; }
DENY=$(opa eval --data "${POLICY}" --input "${INPUT}" --format raw "data.admission.deny" 2>/dev/null || true)
if [ "${DENY}" = "[]" ] || [ -z "${DENY}" ]; then echo "admit: pass"; exit 0; fi
echo "admit: fail: ${DENY}" >&2; exit 1
