#!/usr/bin/env bash
set -euo pipefail
mkdir -p reports/sca
python ci/scripts/dtrack-upload.py
