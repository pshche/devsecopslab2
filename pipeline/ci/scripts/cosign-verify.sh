#!/usr/bin/env bash
set -euo pipefail
IMAGE_REF=$(cat artifacts/image/digest.txt)
PUB="security/keys/cosign.pub"
mkdir -p artifacts/signature
cosign verify --key "${PUB}" --insecure-ignore-tlog --allow-http-registry \
  "${IMAGE_REF}" > artifacts/signature/verify-signature.json
cosign verify-attestation --key "${PUB}" --type cyclonedx --insecure-ignore-tlog --allow-http-registry \
  "${IMAGE_REF}" > artifacts/signature/verify-attestation.json
echo "verified"
