#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts/sbom
SBOM="artifacts/sbom/cyclonedx.json"
ERR="artifacts/sbom/error.txt"

TARGET="${CI_PROJECT_DIR:-$(pwd)}"
echo "cdxgen: target=${TARGET}"

set +e
node /opt/cdxgen/bin/cdxgen.js \
  -t python \
  --spec-version 1.6 \
  -o "${SBOM}" \
  "${TARGET}"
RC=$?
set -e

if [ "${RC}" -ne 0 ]; then
  echo "cdxgen: не удалось сгенерировать BOM (exit ${RC})." > "${ERR}"
  exit 1
fi

if [ ! -s "${SBOM}" ]; then
  echo "cdxgen: файл SBOM отсутствует или пуст." > "${ERR}"
  exit 1
fi

COUNT=$(node -e "const b=require('./${SBOM}'); console.log((b.components||[]).length)")
if [ "${COUNT}" -eq 0 ]; then
  echo "cdxgen: SBOM не содержит компонентов (0 components)." > "${ERR}"
  exit 1
fi

echo "cdxgen: SBOM OK, components=${COUNT}, specVersion=$(node -e "console.log(require('./${SBOM}').specVersion)")"