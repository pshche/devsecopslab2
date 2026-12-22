#!/usr/bin/env python3
import json, os, pathlib, sys

DIFF_AWARE = {"secrets", "sast", "sca"}

agg = pathlib.Path("artifacts/normalized/aggregated.json")
base = pathlib.Path("security/baseline/findings.json")

if not agg.is_file():
    print("diff-baseline: aggregated.json not found", file=sys.stderr)
    sys.exit(1)

cur = json.loads(agg.read_text())

# baseline может отсутствовать или быть пустым — тогда все находки "new"
if not base.is_file() or base.stat().st_size < 3:
    bl = []
else:
    try:
        bl = json.loads(base.read_text())
        if not isinstance(bl, list):
            bl = []
    except Exception:
        bl = []

by_fp = {f["fingerprint"]: f for f in bl}
cur_fps = {f["fingerprint"] for f in cur}

is_mr = os.environ.get("CI_PIPELINE_SOURCE") == "merge_request_event"

# пометить: existing / new
for f in cur:
    f["status"] = "existing" if f["fingerprint"] in by_fp else "new"

# пометить baseline-находки, которых нет в текущем
resolved = []
for fp, f in by_fp.items():
    if fp in cur_fps:
        continue
    # FIX: было category → check
    cat = f.get("check") or f.get("category", "")
    if is_mr and cat in DIFF_AWARE:
        f["status"] = "unresolved_mr"
    else:
        f["status"] = "resolved"
    resolved.append(f)

# diff.json — как было
out = pathlib.Path("artifacts/normalized/diff.json")
out.write_text(
    json.dumps({"current": cur, "resolved_or_unresolved": resolved}, indent=2, ensure_ascii=False),
    encoding="utf-8",
)

# FIX: перезаписать aggregated.json, чтобы gate1 видел status
agg.write_text(json.dumps(cur, indent=2, ensure_ascii=False), encoding="utf-8")

# диагностика (в trace видно распределение)
from collections import Counter
statuses = Counter(f.get("status") for f in cur)
print(f"diff-baseline: total={len(cur)} statuses={dict(statuses)} resolved={len(resolved)}")