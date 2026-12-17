#!/usr/bin/env bash
set -euo pipefail
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git tag -a v0.9.0 -m "L6: tech debt release"
git push origin v0.9.0