#!/usr/bin/env bash
set -euo pipefail
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ]; then MODE="merge_request"; else MODE="release"; fi
BUILD_ID="${CI_PIPELINE_ID}-${CI_COMMIT_SHORT_SHA}"
URL="${GATE2_URL:?set GATE2_URL}"
if [ "${MODE}" = "merge_request" ]; then
  TOKEN="${GATE2_TOKEN_MR:?set GATE2_TOKEN_MR}"
else
  TOKEN="${GATE2_TOKEN_RELEASE:?set GATE2_TOKEN_RELEASE}"
fi
OUT="artifacts/gate2/decision.json"; ERR="artifacts/gate2/error.txt"
mkdir -p artifacts/gate2
python3 - "$MODE" "$BUILD_ID" <<'PY'
import json, os, pathlib, sys
mode,bid=sys.argv[1],sys.argv[2]
agg=pathlib.Path("artifacts/normalized/aggregated.json")
cov=pathlib.Path("artifacts/normalized/coverage.json")
if not agg.is_file() or not cov.is_file(): sys.exit(2)
findings=json.loads(agg.read_text()); coverage=json.loads(cov.read_text())
if mode=="merge_request": findings=[f for f in findings if f.get("status")=="new"]
counts={s:0 for s in ("critical","high","medium","low","unknown")}; secrets=0
for f in findings:
    sev=f.get("severity")
    if sev in counts: counts[sev]+=1
    else: counts["unknown"]+=1
    if f.get("category")=="secrets": secrets+=1
payload={"build_id":bid,"gate":mode,"sha":os.environ.get("CI_COMMIT_SHA",""),
         "ref":os.environ.get("CI_COMMIT_REF_NAME",""),"counts":counts,"secrets":secrets,
         "missing_checks":coverage.get("missing",[])}
pathlib.Path("artifacts/gate2/payload.json").write_text(json.dumps(payload,indent=2))
PY
RESP=""; RC=1
for attempt in 1 2 3; do
  set +e
  RESP=$(curl -sS -X POST "${URL}/api/v1/decisions" \
    -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
    --data @artifacts/gate2/payload.json)
  RC=$?
  set -e
  [ "${RC}" -eq 0 ] && break
  case "${RC}" in 6|7|28|35|52|56) sleep $((attempt*2));; *) break;; esac
done
if [ "${RC}" -ne 0 ]; then
  echo "network fail" > "${ERR}"
  if [ "${MODE}" = "merge_request" ]; then
    echo '{"verdict":"manual_review","error":"service unavailable (fail-open)"}' > "${OUT}"; exit 30
  else
    echo '{"verdict":"fail","error":"service unavailable (fail-closed)"}' > "${OUT}"; exit 1
  fi
fi
echo "${RESP}" > "${OUT}"
V=$(python3 -c "import json;print(json.load(open('${OUT}'))['verdict'])")
case "${V}" in pass) exit 0;; manual_review) exit 30;; fail) exit 1;; *) exit 2;; esac
