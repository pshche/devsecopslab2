#!/usr/bin/env bash
set -euo pipefail
mkdir -p reports/sca
python ci/scripts/dtrack-upload.py || {
  echo "=== DTrack upload failed ==="
  cat reports/sca/error.txt 2>/dev/null || echo "(no error.txt)"
  exit 1
}