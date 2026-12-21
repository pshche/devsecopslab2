#!/usr/bin/env bash
set -euo pipefail

if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ]; then MODE="merge_request"; else MODE="release"; fi
INPUT="artifacts/normalized/gate-input.json"
DECISION="artifacts/gate1/decision.json"
LOG="artifacts/gate1/audit.log"
mkdir -p artifacts/gate1

echo "=== gate1: mode=${MODE} ==="

# 1) build gate-input.json
python3 - "$MODE" <<'PY'
import json, pathlib, sys
mode = sys.argv[1]
agg = pathlib.Path("artifacts/normalized/aggregated.json")
cov = pathlib.Path("artifacts/normalized/coverage.json")
if not agg.is_file() or not cov.is_file():
    print("gate1: no aggregated.json or coverage.json", file=sys.stderr)
    sys.exit(2)
findings = json.loads(agg.read_text())
coverage = json.loads(cov.read_text())
pathlib.Path("artifacts/normalized/gate-input.json").write_text(
    json.dumps({"mode": mode, "findings": findings, "coverage": coverage})
)
print(f"gate1: input written, mode={mode}, findings={len(findings)}, missing={len(coverage.get('missing',[]))}")
PY

# 2) fetch main policy — отдельно policy и exceptions
echo "=== gate1: git fetch origin main ==="
git fetch origin main --depth=1 2>&1 | tail -5 || echo "WARN: git fetch failed"
echo "=== gate1: branches ==="
git branch -a 2>&1 | head -20

mkdir -p /tmp/gate1-main
echo "=== gate1: archive security/policy ==="
git archive origin/main security/policy 2>/tmp/archive-policy.err | tar -x -C /tmp/gate1-main 2>/tmp/tar-policy.err || { echo "WARN: archive security/policy failed"; cat /tmp/archive-policy.err /tmp/tar-policy.err 2>/dev/null; }

echo "=== gate1: archive security/exceptions ==="
git archive origin/main security/exceptions 2>/tmp/archive-exc.err | tar -x -C /tmp/gate1-main 2>/tmp/tar-exc.err || { echo "WARN: archive security/exceptions failed (may be missing in main)"; cat /tmp/archive-exc.err /tmp/tar-exc.err 2>/dev/null; }

POLICY_DIR="/tmp/gate1-main/security/policy"
EXC_DIR="/tmp/gate1-main/security/exceptions"

echo "=== gate1: files in ${POLICY_DIR} ==="
ls -la "${POLICY_DIR}" 2>&1 || echo "(no dir)"
echo "=== gate1: files in ${EXC_DIR} ==="
ls -la "${EXC_DIR}" 2>&1 || echo "(no dir)"

# --- required files check ---
if [ ! -f "${POLICY_DIR}/security.rego" ]; then
  echo "FATAL: security.rego NOT FOUND in ${POLICY_DIR}"
  echo '{"v":"fail","vio":[],"hq":[],"ae":[],"w":[],"e":["no policy in main"]}' > "${DECISION}"
  exit 2
fi

if [ ! -f "${POLICY_DIR}/merge_request.json" ]; then
  echo "FATAL: merge_request.json NOT FOUND in ${POLICY_DIR}"
  echo '{"v":"fail","vio":[],"hq":[],"ae":[],"w":[],"e":["no merge_request.json in main"]}' > "${DECISION}"
  exit 2
fi

if [ ! -f "${POLICY_DIR}/release.json" ]; then
  echo "FATAL: release.json NOT FOUND in ${POLICY_DIR}"
  echo '{"v":"fail","vio":[],"hq":[],"ae":[],"w":[],"e":["no release.json in main"]}' > "${DECISION}"
  exit 2
fi

if [ ! -f "${POLICY_DIR}/exception_limits_days.json" ]; then
  echo "FATAL: exception_limits_days.json NOT FOUND in ${POLICY_DIR}"
  echo '{"v":"fail","vio":[],"hq":[],"ae":[],"w":[],"e":["no exception_limits_days.json in main"]}' > "${DECISION}"
  exit 2
fi

# 3) collect exceptions (empty allowed)
python3 - <<'PY'
import glob, json, yaml, sys, os
exc = []
exc_dir = "/tmp/gate1-main/security/exceptions"
if os.path.isdir(exc_dir):
    for f in sorted(glob.glob(os.path.join(exc_dir, "*.yaml"))):
        try:
            with open(f, encoding="utf-8") as fh:
                exc.append(yaml.safe_load(fh))
        except Exception as e:
            print(f"WARN: parse {f}: {e}", file=sys.stderr)
with open("/tmp/exceptions.json", "w", encoding="utf-8") as fh:
    json.dump({"exceptions": exc}, fh)
print(f"gate1: exceptions loaded: {len(exc)}")
PY

# 4) run OPA — КЛЮЧИ В ДВОЙНЫХ КАВЫЧКАХ (OPA 1.x strict)
echo "=== gate1: running opa eval ==="
set +e
opa eval \
  --data "${POLICY_DIR}/" \
  --data /tmp/exceptions.json \
  --input "${INPUT}" \
  --format json \
  '{
    "v":   data.devsecops.gate1.verdict,
    "vio": data.devsecops.gate1.violations,
    "hq":  data.devsecops.gate1.human_questions,
    "ae":  data.devsecops.gate1.applied_exceptions,
    "w":   data.devsecops.gate1.warnings,
    "e":   data.devsecops.gate1.errors
  }' > "${DECISION}" 2>/tmp/opa-eval.err
OPA=$?
set -e

if [ "${OPA}" -ne 0 ]; then
  echo "FATAL: opa eval failed (exit ${OPA})"
  echo "=== opa stderr ==="
  cat /tmp/opa-eval.err
  echo "=== decision before overwrite ==="
  cat "${DECISION}" 2>/dev/null || true
  echo '{"v":"fail","vio":[],"hq":[],"ae":[],"w":[],"e":["opa eval failed"]}' > "${DECISION}"
  exit 2
fi

echo "=== gate1: opa eval result ==="
cat "${DECISION}"
echo

# 5) log
echo "{\"ts\":\"$(date -u +%FT%TZ)\",\"mode\":\"${MODE}\",\"decision\":$(cat "${DECISION}")}" >> "${LOG}"

# 6) verdict — opa eval возвращает {"result":[{"expressions":[{"value":{...}}]}]}
V=$(python3 -c "
import json
d = json.load(open('${DECISION}'))
try:
    v = d['result'][0]['expressions'][0]['value']['v']
except (KeyError, IndexError, TypeError):
    v = d.get('v', 'fail')
print(v)
")
echo "=== gate1: verdict=${V} ==="
case "${V}" in
  pass) exit 0 ;;
  manual_review) exit 30 ;;
  fail) exit 1 ;;
  *) echo "FATAL: unknown verdict '${V}'"; exit 2 ;;
esac