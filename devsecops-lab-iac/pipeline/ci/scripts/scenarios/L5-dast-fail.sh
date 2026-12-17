#!/usr/bin/env bash
set -euo pipefail
# L5: сымитировать сбой DAST → gate1=manual_review (неполное покрытие)
# Механизм: сломать /health в этой ветке → deploy упадёт → dast skipped → coverage.missing содержит zap
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L5-dast-fail

# Ломаем /health: меняем возвращаемое поле version на неверное
python3 - <<'PY'
import pathlib, re
p = pathlib.Path("app/main.py")
text = p.read_text(encoding="utf-8")
# Ищем /health и подменяем version на строку, которая не совпадёт с SHA
new = re.sub(
    r'(@app\.get\("/health"\)\s*\ndef [^\n]+\n(?:.*\n)*?)(\s*return\s+.*)',
    r'\1    return {"status": "ok", "version": "MISMATCH"}\n',
    text,
    count=1,
)
if new == text:
    raise SystemExit("не удалось найти /health в app/main.py")
p.write_text(new, encoding="utf-8")
PY

git commit -am "L5: break /health version to trigger deploy fail → dast skipped"
git push -u origin scenario/L5-dast-fail
echo "Создай MR: http://gitlab.local:8080/devsecops/devsecops-lab/-/merge_requests/new?merge_request[source_branch]=scenario/L5-dast-fail"
echo
echo "Ожидается: deploy fail (version != SHA), dast skipped, aggregate.coverage.missing содержит"
echo "  artifacts/dast/zap.json → gate1 = manual_review (MR fail-open)"