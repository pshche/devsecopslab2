#!/usr/bin/env bash
set -euo pipefail
FP="${1:-REPLACE_FINGERPRINT}"
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L4a-exception
mkdir -p security/exceptions
cat > security/exceptions/h11-0.14.0.yaml <<EOF
id: exc-l4-h11
fingerprint: "$FP"
reason: "Временное исключение до обновления h11"
owner: "developer"
approved_by: "appsec"
ticket: "SEC-42"
created: "2026-01-01T00:00:00Z"
expires: "2026-12-31T23:59:59Z"
EOF
git add security/exceptions/h11-0.14.0.yaml
git commit -am "L4a: add valid exception"
git push -u origin scenario/L4a-exception