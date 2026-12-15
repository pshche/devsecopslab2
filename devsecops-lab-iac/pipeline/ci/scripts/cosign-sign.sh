#!/usr/bin/env bash
set -euo pipefail
IMAGE_REF=$(cat artifacts/image/digest.txt)
cosign sign --key env://COSIGN_PRIVATE_KEY \
  --annotations "commit=${CI_COMMIT_SHA}" --annotations "pipeline=${CI_PIPELINE_ID}" \
  --allow-http-registry --tlog-upload=false --yes "${IMAGE_REF}"
cosign attest --key env://COSIGN_PRIVATE_KEY --type cyclonedx \
  --predicate artifacts/image/sbom-cyclonedx.json \
  --allow-http-registry --tlog-upload=false --yes "${IMAGE_REF}"
echo "signed+attested"
