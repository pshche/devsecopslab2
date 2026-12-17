#!/usr/bin/env bash
set -euo pipefail
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L2-sqli
cat >> app/main.py <<'PY'

@app.get("/search-raw")
def search_raw(q: str):
    conn = sqlite3.connect(os.getenv("NOTES_DB_PATH", "/tmp/notes.db"))
    cur = conn.cursor()
    cur.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'")
    return cur.fetchall()
PY
git commit -am "L2: add SQLi route"
git push -u origin scenario/L2-sqli