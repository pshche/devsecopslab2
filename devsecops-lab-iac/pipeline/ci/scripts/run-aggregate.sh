#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/normalized artifacts/report
set +e; python ci/scripts/normalize.py; NORM=$?; set -e
echo "${NORM}" > artifacts/normalized/exit-code.txt
set +e
python ci/scripts/aggregate.py
python ci/scripts/diff-baseline.py
python ci/scripts/report.py
set -e
exit 0
