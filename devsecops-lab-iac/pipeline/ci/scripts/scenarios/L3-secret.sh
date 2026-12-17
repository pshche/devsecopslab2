#!/usr/bin/env bash
set -euo pipefail
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L3-secret
echo 'TOKEN=glpat-1234567890abcdefghij' >> app/config.py
git commit -am "L3: add test token"
git push -u origin scenario/L3-secret