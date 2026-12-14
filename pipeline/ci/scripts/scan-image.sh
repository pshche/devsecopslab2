#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/image
IMAGE_TAG=$(cat artifacts/image/local-tag.txt)
VULN="artifacts/image/trivy.json"
SBOM="artifacts/image/sbom-cyclonedx.json"
set +e
trivy image --format json --output "${VULN}" --exit-code 0 "${IMAGE_TAG}"; RC=$?
set -e
[ "${RC}" -le 1 ] || { echo "trivy vuln err ${RC}"; exit 1; }
trivy image --format cyclonedx --output "${SBOM}" "${IMAGE_TAG}"
echo "scanned"
