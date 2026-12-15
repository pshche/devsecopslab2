#!/usr/bin/env python3
import json, os, pathlib
from collections import Counter
def read_jsonl(p):
    out=[]
    if not pathlib.Path(p).is_file(): return out
    for l in pathlib.Path(p).read_text().splitlines():
        try: out.append(json.loads(l))
        except: pass
    return out
g1=read_jsonl("artifacts/gate1/audit.log")
g2=read_jsonl(os.environ.get("GATE2_AUDIT_LOG","/audit/audit.log"))
v1=Counter(d.get("decision",{}).get("v") for d in g1)
v2=Counter(d.get("verdict") for d in g2)
with_exc=sum(1 for d in g1 if (d.get("decision",{}).get("ae") or []))
lines=["# Метрики","","## Gate-1"]
for k,n in v1.items(): lines.append(f"- {k}: {n}")
lines+=["","## Gate-2"]
for k,n in v2.items(): lines.append(f"- {k}: {n}")
lines+=["","## Исключения",f"- с исключениями: {with_exc}"]
div=[]
if g1 and g2:
    last1=g1[-1].get("decision",{}).get("v"); last2=g2[-1].get("verdict")
    if last1 and last2 and last1!=last2: div.append(f"Gate-1={last1}, Gate-2={last2}")
lines+=["","## Расхождения"]+([f"- {d}" for d in div] or ["- нет"])
pathlib.Path("docs/metrics.md").write_text("\n".join(lines))
