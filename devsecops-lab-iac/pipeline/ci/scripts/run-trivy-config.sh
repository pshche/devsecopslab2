#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/iac
OUT="artifacts/iac/trivy.json"
TARGETS="Dockerfile deploy/k8s deploy/terraform deploy/gitops"
set +e
trivy config --format json --output "${OUT}" --exit-code 0 ${TARGETS}
RC=$?
set -e
if [ "${RC}" -le 1 ]; then exit 0; fi
echo "trivy config: ошибка ${RC}"; exit 1
