#!/usr/bin/env python3
import json, pathlib, sys
diff=json.loads(pathlib.Path("artifacts/normalized/diff.json").read_text())
cov=json.loads(pathlib.Path("artifacts/normalized/coverage.json").read_text())
cur=diff["current"]; by_sev={s:0 for s in ["critical","high","medium","low","info"]}; by_cat={}; new_hp=[]
for f in cur:
    by_sev[f["severity"]]=by_sev.get(f["severity"],0)+1
    by_cat[f["category"]]=by_cat.get(f["category"],0)+1
    if f["status"]=="new" and f["severity"] in ("critical","high"): new_hp.append(f)
versions={}
for f in cur: versions.setdefault(f["tool"],f["tool_version"])
out=pathlib.Path("artifacts/report"); out.mkdir(parents=True,exist_ok=True)
(out/"summary.json").write_text(json.dumps({"coverage":cov,"by_severity":by_sev,"by_category":by_cat,"new_high_plus":new_hp,"versions":versions},indent=2))
lines=["# Сводный отчёт","","## Покрытие"]
for s,c in cov.get("sources",{}).items(): lines.append(f"- {s}: {c}")
for m in cov.get("missing",[]): lines.append(f"- **ОТСУТСТВУЕТ**: {m}")
lines.append("\n## Критичность")
for s in ["critical","high","medium","low","info"]: lines.append(f"- {s}: {by_sev.get(s,0)}")
(out/"summary.md").write_text("\n".join(lines))
