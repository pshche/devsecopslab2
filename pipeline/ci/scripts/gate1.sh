#!/usr/bin/env bash
set -euo pipefail
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ]; then MODE="merge_request"; else MODE="release"; fi
INPUT="artifacts/normalized/gate-input.json"
DECISION="artifacts/gate1/decision.json"
LOG="artifacts/gate1/audit.log"
mkdir -p artifacts/gate1
python3 - "$MODE" <<'PY'
import json, pathlib, sys
mode=sys.argv[1]
agg=pathlib.Path("artifacts/normalized/aggregated.json")
cov=pathlib.Path("artifacts/normalized/coverage.json")
if not agg.is_file() or not cov.is_file(): print("no agg/cov",file=sys.stderr); sys.exit(2)
findings=json.loads(agg.read_text()); coverage=json.loads(cov.read_text())
pathlib.Path("artifacts/normalized/gate-input.json").write_text(
    json.dumps({"mode":mode,"findings":findings,"coverage":coverage}))
PY
git fetch origin main --depth=1 >/dev/null 2>&1 || true
mkdir -p /tmp/gate1-main
git archive origin/main security/policy security/exceptions 2>/dev/null | tar -x -C /tmp/gate1-main || true
POLICY_DIR="/tmp/gate1-main/security/policy"
EXC_DIR="/tmp/gate1-main/security/exceptions"
[ -f "${POLICY_DIR}/security.rego" ] || { echo '{"verdict":"fail","errors":["no policy"]}' > "${DECISION}"; exit 2; }
python3 - <<'PY'
import glob, json, yaml
exc=[]
for f in sorted(glob.glob("/tmp/gate1-main/security/exceptions/*.yaml")):
    with open(f, encoding="utf-8") as fh: exc.append(yaml.safe_load(fh))
with open("/tmp/exceptions.json","w",encoding="utf-8") as fh: json.dump({"exceptions":exc},fh)
PY
set +e
opa eval --data "${POLICY_DIR}/security.rego" --data "${POLICY_DIR}/config/data.json" \
  --data /tmp/exceptions.json --input "${INPUT}" --format json \
  '{v:data.devsecops.gate1.verdict,vio:data.devsecops.gate1.violations,hq:data.devsecops.gate1.human_questions,ae:data.devsecops.gate1.applied_exceptions,w:data.devsecops.gate1.warnings,e:data.devsecops.gate1.errors}' > "${DECISION}" 2>/dev/null
OPA=$?
set -e
[ "${OPA}" -eq 0 ] || { echo '{"verdict":"fail","errors":["opa failed"]}' > "${DECISION}"; exit 2; }
echo "{\"ts\":\"$(date -u +%FT%TZ)\",\"mode\":\"${MODE}\",\"decision\":$(cat "${DECISION}")}" >> "${LOG}"
V=$(python3 -c "import json;print(json.load(open('${DECISION}'))['v'])")
case "${V}" in pass) exit 0;; manual_review) exit 30;; fail) exit 1;; *) exit 2;; esac
