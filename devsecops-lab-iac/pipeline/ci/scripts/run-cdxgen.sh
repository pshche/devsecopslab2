#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/sbom
SBOM="artifacts/sbom/cyclonedx.json"
ERR="artifacts/sbom/error.txt"
set +e
cdxgen -t python -o "${SBOM}" .
RC=$?
set -e
if [ "${RC}" -ne 0 ]; then echo "cdxgen failed" > "${ERR}"; exit 1; fi
[ -s "${SBOM}" ] || { echo "empty sbom" > "${ERR}"; exit 1; }
COUNT=$(node -e "const b=require('./${SBOM}');console.log((b.components||[]).length)")
if [ "${COUNT}" -eq 0 ]; then echo "0 components" > "${ERR}"; exit 1; fi
echo "sbom ok, components=${COUNT}"
