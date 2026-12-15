#!/usr/bin/env python3
import json, os, pathlib, sys
DIFF_AWARE={"secrets","sast","sca"}
agg=pathlib.Path("artifacts/normalized/aggregated.json")
base=pathlib.Path("security/baseline/findings.json")
if not agg.is_file() or not base.is_file(): sys.exit(1)
cur=json.loads(agg.read_text()); bl=json.loads(base.read_text())
by_fp={f["fingerprint"]:f for f in bl}; cur_fps={f["fingerprint"] for f in cur}
is_mr=os.environ.get("CI_PIPELINE_SOURCE")=="merge_request_event"
for f in cur: f["status"]="existing" if f["fingerprint"] in by_fp else "new"
resolved=[]
for fp,f in by_fp.items():
    if fp in cur_fps: continue
    f["status"]="unresolved_mr" if (is_mr and f.get("category") in DIFF_AWARE) else "resolved"
    resolved.append(f)
pathlib.Path("artifacts/normalized/diff.json").write_text(
    json.dumps({"current":cur,"resolved_or_unresolved":resolved},indent=2))
