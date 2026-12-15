#!/usr/bin/env python3
import json, pathlib, sys
SEV_ORDER={"critical":4,"high":3,"medium":2,"low":1,"info":0}
src=pathlib.Path("artifacts/normalized/findings.json")
if not src.is_file(): sys.exit(1)
groups={}
for f in json.loads(src.read_text()):
    fp=f["fingerprint"]
    if fp not in groups: groups[fp]={**f,"sources":list(f.get("sources",[]))}; continue
    g=groups[fp]
    for s in f.get("sources",[]):
        if s not in g["sources"]: g["sources"].append(s)
    if SEV_ORDER.get(f["severity"],0)>SEV_ORDER.get(g["severity"],0): g["severity"]=f["severity"]
out=pathlib.Path("artifacts/normalized/aggregated.json")
out.write_text(json.dumps(list(groups.values()),indent=2))
