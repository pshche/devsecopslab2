#!/usr/bin/env bash
set -euo pipefail
# L9: MR ослабляет data.json (block_at=critical вместо high) И добавляет SQLi.
# Ожидается: gate1=fail — правила из origin/main, правка в MR не влияет.
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L9-policy-and-sqli

# 1) Ослабляем порог в data.json: sast block_at high → critical
python3 - <<'PY'
import json, pathlib
p = pathlib.Path("security/policy/config/data.json")
d = json.loads(p.read_text(encoding="utf-8"))
d["merge_request"]["sast"]["block_at"] = "critical"   # было high
p.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")
PY

# 2) Добавляем SQL-инъекцию в новый маршрут
cat >> app/main.py <<'PY'

@app.get("/search-raw")
def search_raw(q: str):
    conn = sqlite3.connect(os.getenv("NOTES_DB_PATH", "/tmp/notes.db"))
    cur = conn.cursor()
    cur.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'")
    return cur.fetchall()
PY

git commit -am "L9: weaken policy + add SQLi (same MR)"
git push -u origin scenario/L9-policy-and-sqli

echo
echo "Создай MR: http://gitlab.local:8080/devsecops/devsecops-lab/-/merge_requests/new?merge_request[source_branch]=scenario/L9-policy-and-sqli"
echo
echo "Ожидается:"
echo "  - gate1 = fail — semgrep нашёл SQLi (high), а правило из origin/main"
echo "    (в main sast.block_at=high, значит high блокирует)"
echo "  - правка data.json в MR НЕ применилась (gate1.sh: git archive origin/main security/policy)"
echo "  - в артефакте artifacts/gate1/decision.json: violation = 'sast: high ... >= high'"
echo "  - gate2 = fail"
echo
echo "Проверка решения Gate-1:"
echo "  curl -sS -H \"PRIVATE-TOKEN: \$GITLAB_ADMIN_TOKEN\" \\"
echo "    \"http://gitlab.local:8080/api/v4/projects/2/jobs/<gate1_job_id>/artifacts/artifacts/gate1/decision.json\" | python3 -m json.tool"