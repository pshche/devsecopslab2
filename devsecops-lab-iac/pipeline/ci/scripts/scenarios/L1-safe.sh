#!/usr/bin/env bash
set -euo pipefail
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L1-safe
echo "" >> README.md
git commit -am "L1: safe change"
git push -u origin scenario/L1-safe
echo "Создай MR: http://gitlab.local:8080/devsecops/devsecops-lab/-/merge_requests/new?merge_request[source_branch]=scenario/L1-safe"