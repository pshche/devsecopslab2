#!/usr/bin/env bash
set -euo pipefail
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L4-vuln
echo "h11==0.14.0" >> requirements.txt
git commit -am "L4: pin h11==0.14.0"
git push -u origin scenario/L4-vuln