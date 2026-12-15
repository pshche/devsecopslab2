#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/image
IMAGE_TAG="${CI_REGISTRY_IMAGE}:${CI_COMMIT_SHORT_SHA}"
docker build -t "${IMAGE_TAG}" .
echo "${IMAGE_TAG}" > artifacts/image/local-tag.txt
echo "built: ${IMAGE_TAG}"
