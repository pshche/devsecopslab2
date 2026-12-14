#!/usr/bin/env bash
set -euo pipefail
SOURCE_REF=$(cat artifacts/image/digest.txt)
RELEASE_TAG="${CI_COMMIT_TAG:?}"
DEST_REF="${CI_REGISTRY_IMAGE}/releases:${RELEASE_TAG}"
crane copy "${SOURCE_REF}" "${DEST_REF}"
S=$(crane digest "${SOURCE_REF}"); D=$(crane digest "${DEST_REF}")
[ "$S" = "$D" ] || { echo "digest changed"; exit 1; }
echo "released ${RELEASE_TAG} digest=${S}"
