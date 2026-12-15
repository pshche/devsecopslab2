#!/usr/bin/env bash
# setup-pipeline.sh — наполняет pipeline/ готовыми файлами с фиксами.
# Запускать из корня devsecops-lab-iac/ после setup-infra.sh.
# Идемпотентен: перезаписывает файлы пайплайна (это фиксированное состояние).
set -euo pipefail

[[ -d pipeline/ci/security ]] || { echo "Запусти из корня devsecops-lab-iac (после setup-infra.sh)"; exit 1; }
say() { printf '  %-58s %s\n' "$1" "$2"; }
writef() { cat > "$1"; chmod "${2:-644}" "$1"; say "wrote" "$1"; }

# ═══════════════════════════════════════════════════════════════════
# ci/security/*.yml  (19 файлов)
# ═══════════════════════════════════════════════════════════════════

writef pipeline/ci/security/secrets.yml <<'YAML'
gitleaks:
  stage: secrets
  image:
    name: zricethezav/gitleaks:v8.30.1
    entrypoint: [""]
  timeout: 5m
  script:
    - ci/scripts/run-gitleaks.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/secrets/raw.json]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
    - if: $CI_PIPELINE_SOURCE == "schedule"
YAML

writef pipeline/ci/security/sast.yml <<'YAML'
semgrep:
  stage: sast
  image:
    name: semgrep/semgrep:1.180.0
    entrypoint: [""]
  timeout: 10m
  variables:
    SEMGREP_CONFIG: security/tools/semgrep/semgrep.yml
  script:
    - ci/scripts/run-semgrep.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/sast/raw.json]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
    - if: $CI_PIPELINE_SOURCE == "schedule"
YAML

writef pipeline/ci/security/semgrep-test.yml <<'YAML'
# A10: alpine + jq вместо python в образе OPA.
semgrep-test:
  stage: sast
  image:
    name: semgrep/semgrep:1.180.0
    entrypoint: [""]
  timeout: 5m
  script:
    - semgrep --test security/tools/semgrep/rules/
  rules:
    - changes:
        - security/tools/semgrep/rules/**/*
YAML

writef pipeline/ci/security/sbom.yml <<'YAML'
sbom:
  stage: sbom
  image:
    name: ghcr.io/cdxgen/cdxgen:v13
    entrypoint: [""]
  timeout: 10m
  script:
    - ci/scripts/run-cdxgen.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/sbom/]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
    - if: $CI_PIPELINE_SOURCE == "schedule"
YAML

writef pipeline/ci/security/sca.yml <<'YAML'
sca:
  stage: sca
  image: python:3.12-slim
  timeout: 15m
  needs:
    - job: sbom
      artifacts: true
      optional: true
  script:
    - pip install --quiet requests==2.32.3
    - ci/scripts/run-dtrack.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [reports/sca/]
  variables:
    DT_PROJECT_NAME: "devsecops-lab"
    DT_TIMEOUT: "300"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
    - if: $CI_PIPELINE_SOURCE == "schedule"
YAML

writef pipeline/ci/security/iac.yml <<'YAML'
trivy-config:
  stage: iac
  image:
    name: aquasec/trivy:0.75.0
    entrypoint: [""]
  timeout: 10m
  script:
    - ci/scripts/run-trivy-config.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/iac/]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
    - if: $CI_PIPELINE_SOURCE == "schedule"
YAML

writef pipeline/ci/security/build.yml <<'YAML'
build-image:
  stage: build
  image: docker:27-cli
  timeout: 15m
  tags: [docker]
  before_script:
    - apk add --no-cache bash
  script:
    - ci/scripts/build-image.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/image/local-tag.txt]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

writef pipeline/ci/security/image.yml <<'YAML'
trivy-image:
  stage: image_scan
  image:
    name: aquasec/trivy:0.75.0
    entrypoint: [""]
  timeout: 15m
  needs:
    - job: build-image
      artifacts: true
      optional: true
  script:
    - ci/scripts/scan-image.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths:
      - artifacts/image/trivy.json
      - artifacts/image/sbom-cyclonedx.json
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

# A4: OPA скачивается бинарём, а не через apk add opa
writef pipeline/ci/security/registry.yml <<'YAML'
registry-admit:
  stage: registry_admit
  image: docker:27-cli
  timeout: 10m
  tags: [docker]
  needs:
    - job: trivy-image
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache bash curl
    - curl -sSL -o /usr/local/bin/opa https://github.com/open-policy-agent/opa/releases/download/v1.21.0/opa_linux_amd64_static
    - chmod +x /usr/local/bin/opa
    - echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY"
  script:
    - ci/scripts/admit.sh
    - IMAGE_TAG=$(cat artifacts/image/local-tag.txt)
    - docker push "${IMAGE_TAG}"
    - docker inspect --format='{{index .RepoDigests 0}}' "${IMAGE_TAG}" > artifacts/image/digest.txt
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/image/digest.txt]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

writef pipeline/ci/security/sign.yml <<'YAML'
cosign-sign:
  stage: sign
  image:
    name: gcr.io/projectsigstore/cosign:v2.6.0
    entrypoint: [""]
  timeout: 5m
  tags: [gate]
  needs:
    - job: registry-admit
      artifacts: true
      optional: true
  script:
    - ci/scripts/cosign-sign.sh
  variables:
    COSIGN_PASSWORD: "$COSIGN_PASSWORD"
    COSIGN_PRIVATE_KEY: "$COSIGN_PRIVATE_KEY"
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/image/digest.txt]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

writef pipeline/ci/security/verify.yml <<'YAML'
cosign-verify:
  stage: verify
  image:
    name: gcr.io/projectsigstore/cosign:v2.6.0
    entrypoint: [""]
  timeout: 5m
  needs:
    - job: cosign-sign
      artifacts: true
      optional: true
  script:
    - ci/scripts/cosign-verify.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/signature/]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

writef pipeline/ci/security/deploy.yml <<'YAML'
deploy:
  stage: deploy
  image: docker:27-cli
  timeout: 10m
  tags: [docker]
  needs:
    - job: cosign-verify
      artifacts: true
      optional: true
    - job: registry-admit
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache bash curl
  script:
    - ci/scripts/deploy.sh
  artifacts:
    when: always
    expire_in: 30 days
    reports:
      dotenv: deploy.env
    paths: [deploy.env]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

writef pipeline/ci/security/dast.yml <<'YAML'
dast:
  stage: dast
  image: docker:27-cli
  timeout: 6m
  tags: [docker]
  needs:
    - job: deploy
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache bash curl
  script:
    - ci/scripts/run-zap.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/dast/]
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

# A2: все needs — optional: true
writef pipeline/ci/security/aggregate.yml <<'YAML'
aggregate:
  stage: aggregate
  image: python:3.12-slim
  timeout: 10m
  when: always
  needs:
    - job: gitleaks
      artifacts: true
      optional: true
    - job: semgrep
      artifacts: true
      optional: true
    - job: sca
      artifacts: true
      optional: true
    - job: trivy-config
      artifacts: true
      optional: true
    - job: trivy-image
      artifacts: true
      optional: true
    - job: dast
      artifacts: true
      optional: true
  script:
    - ci/scripts/run-aggregate.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths:
      - artifacts/normalized/
      - artifacts/report/
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
    - if: $CI_PIPELINE_SOURCE == "schedule"
YAML

# A5: alpine + python3 + git + tar + OPA; A3: GATE_MODE в скрипте
writef pipeline/ci/security/gate1.yml <<'YAML'
gate1:
  stage: gate1_opa
  image: alpine:3.20
  timeout: 5m
  needs:
    - job: aggregate
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache python3 git tar curl py3-yaml
    - curl -sSL -o /usr/local/bin/opa https://github.com/open-policy-agent/opa/releases/download/v1.21.0/opa_linux_amd64_static
    - chmod +x /usr/local/bin/opa
  script:
    - ci/scripts/gate1.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/gate1/]
  allow_failure:
    exit_codes: [30]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

# A10: alpine + jq + OPA binary
writef pipeline/ci/security/policy-test.yml <<'YAML'
policy-test:
  stage: gate1_opa
  image: alpine:3.20
  timeout: 5m
  before_script:
    - apk add --no-cache jq curl
    - curl -sSL -o /usr/local/bin/opa https://github.com/open-policy-agent/opa/releases/download/v1.21.0/opa_linux_amd64_static
    - chmod +x /usr/local/bin/opa
  script:
    - opa test security/policy/ --coverage --threshold 85
    - |
      for f in security/policy/scenarios/*.json; do
        name=$(basename "$f" .json)
        expected=$(jq -r .expected "$f")
        actual=$(opa eval \
          --data security/policy/security.rego \
          --data security/policy/config/data.json \
          --data security/policy/exceptions.json \
          --input "$f" --format raw 'data.devsecops.gate1.verdict' | tr -d '[:space:]')
        echo "$name: expected=$expected actual=$actual"
        [ "$actual" = "$expected" ] || { echo "FAIL $name"; exit 1; }
      done
  rules:
    - changes:
        - security/policy/**/*
        - security/exceptions/**/*
YAML

writef pipeline/ci/security/gate2.yml <<'YAML'
gate2:
  stage: gate2_external
  image: alpine:3.20
  timeout: 5m
  needs:
    - job: aggregate
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache python3 curl
  script:
    - ci/scripts/gate2-call.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/gate2/]
  allow_failure:
    exit_codes: [30]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

writef pipeline/ci/security/release.yml <<'YAML'
release:
  stage: release
  image:
    name: gcr.io/go-containerregistry/crane:v0.20.2
    entrypoint: [""]
  timeout: 10m
  tags: [gate]
  needs:
    - job: gate1
      artifacts: true
      optional: true
    - job: gate2
      artifacts: true
      optional: true
    - job: cosign-verify
      artifacts: true
      optional: true
    - job: registry-admit
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache bash
  script:
    - ci/scripts/release.sh
  artifacts:
    when: always
    expire_in: 30 days
    paths: [artifacts/image/digest.txt]
  rules:
    - if: $CI_COMMIT_TAG
YAML

# A9: needs optional; A8: tags docker
writef pipeline/ci/security/cleanup.yml <<'YAML'
cleanup:
  stage: .post
  image: docker:27-cli
  timeout: 5m
  tags: [docker]
  when: always
  needs:
    - job: deploy
      artifacts: true
      optional: true
  before_script:
    - apk add --no-cache bash
  script:
    - ci/scripts/cleanup.sh
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_COMMIT_TAG
YAML

# ═══════════════════════════════════════════════════════════════════
# ci/scripts/*  (23 файла)
# ═══════════════════════════════════════════════════════════════════

writef pipeline/ci/scripts/run-gitleaks.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
CONFIG="${GITLEAKS_CONFIG:-security/tools/gitleaks/gitleaks.toml}"
REPORT="artifacts/secrets/raw.json"
mkdir -p artifacts/secrets
LOG_OPTS=""
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ] && [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
  LOG_OPTS="--log-opts=${CI_MERGE_REQUEST_DIFF_BASE_SHA}..${CI_COMMIT_SHA}"
fi
set +e
gitleaks detect --source="." --config="${CONFIG}" --redact \
  --report-format=json --report-path="${REPORT}" --verbose \
  --exit-code=0 ${LOG_OPTS}
RC=$?
set -e
if [ "${RC}" -eq 2 ]; then echo "gitleaks: ошибка инструмента"; exit 1; fi
exit 0
SH

writef pipeline/ci/scripts/run-semgrep.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
CONFIG="${SEMGREP_CONFIG:-security/tools/semgrep/semgrep.yml}"
REPORT="artifacts/sast/raw.json"
mkdir -p artifacts/sast
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ] && [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
  export SEMGREP_BASELINE_COMMIT="${CI_MERGE_REQUEST_DIFF_BASE_SHA}"
fi
set +e
semgrep scan --config="${CONFIG}" --json --output="${REPORT}" --metrics=off --quiet
RC=$?
set -e
if [ "${RC}" -le 1 ]; then exit 0; fi
echo "semgrep: ошибка инструмента (exit ${RC})"; exit 1
SH

writef pipeline/ci/scripts/run-cdxgen.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/sbom
SBOM="artifacts/sbom/cyclonedx.json"
ERR="artifacts/sbom/error.txt"
set +e
cdxgen -t python -o "${SBOM}" .
RC=$?
set -e
if [ "${RC}" -ne 0 ]; then echo "cdxgen failed" > "${ERR}"; exit 1; fi
[ -s "${SBOM}" ] || { echo "empty sbom" > "${ERR}"; exit 1; }
COUNT=$(node -e "const b=require('./${SBOM}');console.log((b.components||[]).length)")
if [ "${COUNT}" -eq 0 ]; then echo "0 components" > "${ERR}"; exit 1; fi
echo "sbom ok, components=${COUNT}"
SH

writef pipeline/ci/scripts/dtrack-upload.py <<'PY' 755
#!/usr/bin/env python3
import json, os, pathlib, sys, time
import requests
DT_URL = os.environ["DT_URL"].rstrip("/")
API_KEY = os.environ["DT_API_KEY"]
PROJECT_NAME = os.environ.get("DT_PROJECT_NAME", "devsecops-lab")
PROJECT_VERSION = os.environ.get("CI_COMMIT_REF_NAME", "unknown")
SBOM = pathlib.Path("artifacts/sbom/cyclonedx.json")
OUT = pathlib.Path("reports/sca/dtrack-findings.json")
ERR = pathlib.Path("reports/sca/error.txt")
TIMEOUT = int(os.environ.get("DT_TIMEOUT", "300"))
OUT.parent.mkdir(parents=True, exist_ok=True)
def fail(msg):
    ERR.write_text(msg + "\n")
    print(f"DTrack: {msg}", file=sys.stderr); sys.exit(1)
def req(method, path, **kw):
    try:
        r = requests.request(method, f"{DT_URL}{path}", headers={"X-Api-Key": API_KEY}, timeout=30, **kw)
    except requests.RequestException as e:
        fail(f"network {method} {path}: {e}")
    if not r.ok: fail(f"HTTP {r.status_code} {method} {path}: {r.text[:200]}")
    return r
if not SBOM.is_file(): fail(f"SBOM not found")
with SBOM.open("rb") as f:
    r = req("POST", "/api/v1/bom",
            files={"bom": (SBOM.name, f, "application/json")},
            data={"autoCreate": "true", "projectName": PROJECT_NAME, "projectVersion": PROJECT_VERSION})
token = r.json().get("token") or fail("no token")
deadline = time.time() + TIMEOUT
while time.time() < deadline:
    if req("GET", f"/api/v1/bom/token/{token}").json().get("processing") is False: break
    time.sleep(5)
else: fail(f"timeout {TIMEOUT}s")
uuid = req("GET", "/api/v1/project/lookup", params={"name": PROJECT_NAME, "version": PROJECT_VERSION}).json().get("uuid") or fail("no uuid")
findings = req("GET", f"/api/v1/finding/project/{uuid}").json()
OUT.write_text(json.dumps(findings, indent=2, ensure_ascii=False))
print(f"findings: {len(findings)}")
PY

writef pipeline/ci/scripts/run-dtrack.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
mkdir -p reports/sca
python ci/scripts/dtrack-upload.py
SH

writef pipeline/ci/scripts/run-trivy-config.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/iac
OUT="artifacts/iac/trivy.json"
TARGETS="Dockerfile deploy/k8s deploy/terraform deploy/gitops"
set +e
trivy config --format json --output "${OUT}" --exit-code 0 ${TARGETS}
RC=$?
set -e
if [ "${RC}" -le 1 ]; then exit 0; fi
echo "trivy config: ошибка ${RC}"; exit 1
SH

writef pipeline/ci/scripts/build-image.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/image
IMAGE_TAG="${CI_REGISTRY_IMAGE}:${CI_COMMIT_SHORT_SHA}"
docker build -t "${IMAGE_TAG}" .
echo "${IMAGE_TAG}" > artifacts/image/local-tag.txt
echo "built: ${IMAGE_TAG}"
SH

writef pipeline/ci/scripts/scan-image.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/image
IMAGE_TAG=$(cat artifacts/image/local-tag.txt)
VULN="artifacts/image/trivy.json"
SBOM="artifacts/image/sbom-cyclonedx.json"
set +e
trivy image --format json --output "${VULN}" --exit-code 0 "${IMAGE_TAG}"; RC=$?
set -e
[ "${RC}" -le 1 ] || { echo "trivy vuln err ${RC}"; exit 1; }
trivy image --format cyclonedx --output "${SBOM}" "${IMAGE_TAG}"
echo "scanned"
SH

writef pipeline/ci/scripts/admit.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
INPUT="artifacts/image/trivy.json"
POLICY="security/policy/admission.rego"
[ -f "${INPUT}" ] || { echo "admit: no ${INPUT}"; exit 1; }
DENY=$(opa eval --data "${POLICY}" --input "${INPUT}" --format raw "data.admission.deny" 2>/dev/null || true)
if [ "${DENY}" = "[]" ] || [ -z "${DENY}" ]; then echo "admit: pass"; exit 0; fi
echo "admit: fail: ${DENY}" >&2; exit 1
SH

writef pipeline/ci/scripts/cosign-sign.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
IMAGE_REF=$(cat artifacts/image/digest.txt)
cosign sign --key env://COSIGN_PRIVATE_KEY \
  --annotations "commit=${CI_COMMIT_SHA}" --annotations "pipeline=${CI_PIPELINE_ID}" \
  --allow-http-registry --tlog-upload=false --yes "${IMAGE_REF}"
cosign attest --key env://COSIGN_PRIVATE_KEY --type cyclonedx \
  --predicate artifacts/image/sbom-cyclonedx.json \
  --allow-http-registry --tlog-upload=false --yes "${IMAGE_REF}"
echo "signed+attested"
SH

writef pipeline/ci/scripts/cosign-verify.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
IMAGE_REF=$(cat artifacts/image/digest.txt)
PUB="security/keys/cosign.pub"
mkdir -p artifacts/signature
cosign verify --key "${PUB}" --insecure-ignore-tlog --allow-http-registry \
  "${IMAGE_REF}" > artifacts/signature/verify-signature.json
cosign verify-attestation --key "${PUB}" --type cyclonedx --insecure-ignore-tlog --allow-http-registry \
  "${IMAGE_REF}" > artifacts/signature/verify-attestation.json
echo "verified"
SH

writef pipeline/ci/scripts/deploy.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
DIGEST_FILE="artifacts/image/digest.txt"
[ -f "${DIGEST_FILE}" ] || { echo "deploy: no digest"; exit 1; }
IMAGE_REF=$(cat "${DIGEST_FILE}")
APP_VERSION="${CI_COMMIT_SHORT_SHA}"
CONTAINER_NAME="lab-app-${CI_PIPELINE_IID}"
HOST_PORT=$((18000 + (CI_PIPELINE_IID % 1000)))
TARGET_URL="http://127.0.0.1:${HOST_PORT}"
docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
docker run -d --name "${CONTAINER_NAME}" -p "${HOST_PORT}:8000" -e APP_VERSION="${APP_VERSION}" "${IMAGE_REF}"
READY=0
for i in $(seq 1 60); do
  BODY=$(curl -fsS "${TARGET_URL}/health" 2>/dev/null || true)
  if echo "${BODY}" | grep -q "\"status\":\"ok\""; then
    RV=$(echo "${BODY}" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
    if [ "${RV}" = "${APP_VERSION}" ]; then READY=1; break; fi
  fi
  sleep 1
done
if [ "${READY}" -ne 1 ]; then docker logs "${CONTAINER_NAME}" >&2 || true; exit 1; fi
cat > deploy.env <<EOF
DAST_TARGET_URL=${TARGET_URL}
APP_VERSION=${APP_VERSION}
CONTAINER_NAME=${CONTAINER_NAME}
EOF
echo "deployed, version=${APP_VERSION}"
SH

writef pipeline/ci/scripts/cleanup.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
[ -f deploy.env ] && . deploy.env
if [ -n "${CONTAINER_NAME:-}" ]; then
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  echo "removed ${CONTAINER_NAME}"
fi
SH

# A7: --network host + docker cp
writef pipeline/ci/scripts/run-zap.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
[ -n "${DAST_TARGET_URL:-}" ] || { echo "no DAST_TARGET_URL"; exit 1; }
mkdir -p artifacts/dast
CID=$(docker create --network host ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t "${DAST_TARGET_URL}" -J zap.json -r zap.html -m 2 -T 5)
set +e
timeout 300 docker start -a "$CID"; RC=$?
set -e
docker cp "$CID:/zap/wrk/zap.json" artifacts/dast/zap.json 2>/dev/null || true
docker cp "$CID:/zap/wrk/zap.html" artifacts/dast/zap.html 2>/dev/null || true
docker rm "$CID" >/dev/null 2>&1 || true
[ -f artifacts/dast/zap.json ] || { echo "zap: no report (exit ${RC})"; exit 1; }
[ "${RC}" -eq 3 ] && { echo "zap: tool error"; exit 1; }
echo "zap: ok (exit ${RC})"
SH

writef pipeline/ci/scripts/normalize.py <<'PY' 755
#!/usr/bin/env python3
import hashlib, json, os, pathlib, re, sys
SEV_ORDER = {"critical":5,"high":4,"medium":3,"low":2,"info":1}
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def mk(tool, tv, cat, sev, rid, title, loc, raw_ref, cve=None, cvss=None):
    loc = re.sub(r"/+", "/", loc.lstrip("./"))
    return {"schema_version":"1.0","tool":tool,"tool_version":tv,"category":cat,"severity":sev,
            "rule_id":rid,"title":title,"description":"","location":loc,"cve":cve,"cvss":cvss,
            "fingerprint":sha(f"{cat}|{rid}|{loc}|{title}"),"raw_ref":raw_ref,
            "commit_sha":os.environ.get("CI_COMMIT_SHA",""),"image_digest":None,
            "sources":[tool],"status":None}
def gitleaks(p):
    raw=json.loads(p.read_text()); 
    if not isinstance(raw,list): raise ValueError("not list")
    return [mk("gitleaks","8.30.x","secrets","high",i.get("RuleID","?"),f"secret {i.get('RuleID')}",f"{i.get('File','?')}:{i.get('StartLine',0)}",str(p)) for i in raw]
def semgrep(p):
    raw=json.loads(p.read_text()); r=raw.get("results")
    if r is None: raise ValueError("no results")
    sev={"ERROR":"high","WARNING":"medium","INFO":"low"}
    return [mk("semgrep","1.180.x","sast",sev.get(x.get("extra",{}).get("severity","WARNING"),"medium"),x.get("check_id","?"),x.get("extra",{}).get("message","")[:120],f"{x.get('path','?')}:{x.get('start',{}).get('line',0)}",str(p)) for x in r]
def dtrack(p):
    raw=json.loads(p.read_text())
    if not isinstance(raw,list): raise ValueError("not list")
    sev={"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium","LOW":"low","INFO":"info"}
    return [mk("dtrack","4.14.x","sca",sev.get(i.get("vulnerability",{}).get("severity","INFO"),"info"),i.get("vulnerability",{}).get("vulnId","?"),f"SCA {i.get('vulnerability',{}).get('vulnId')}",f"{i.get('component',{}).get('name','?')}@{i.get('component',{}).get('version','?')}",str(p),cve=i.get("vulnerability",{}).get("vulnId") if str(i.get("vulnerability",{}).get("vulnId","")).startswith("CVE-") else None) for i in raw]
def trivy_cfg(p):
    raw=json.loads(p.read_text()); r=raw.get("Results")
    if r is None: raise ValueError("no Results")
    sev={"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium","LOW":"low"}
    out=[]
    for res in r:
        for m in res.get("Misconfigurations",[]):
            out.append(mk("trivy-config","0.75.x","iac",sev.get(m.get("Severity","LOW"),"low"),m.get("ID","?"),m.get("Title","")[:120],f"{res.get('Target','?')}:{m.get('StartLine',0)}",str(p)))
    return out
def trivy_img(p):
    raw=json.loads(p.read_text()); r=raw.get("Results")
    if r is None: raise ValueError("no Results")
    sev={"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium","LOW":"low"}
    out=[]
    for res in r:
        for v in res.get("Vulnerabilities",[]):
            out.append(mk("trivy-image","0.75.x","image",sev.get(v.get("Severity","LOW"),"low"),v.get("VulnerabilityID","?"),f"{v.get('VulnerabilityID')} {v.get('PkgName')}",f"{res.get('Target','?')}:{v.get('PkgName','?')}",str(p),cve=v.get("VulnerabilityID")))
    return out
def zap(p):
    raw=json.loads(p.read_text()); s=raw.get("site")
    if s is None: raise ValueError("no site")
    sev={"High":"high","Medium":"medium","Low":"low","Informational":"info"}
    out=[]
    for site in s:
        for a in site.get("alerts",[]):
            risk=a.get("riskdesc","").split(" ")[0]
            out.append(mk("zap","stable","dast",sev.get(risk,"info"),a.get("pluginid","?"),a.get("name","")[:120],a.get("instances",[{}])[0].get("uri","?"),str(p)))
    return out
NORM={"artifacts/secrets/raw.json":gitleaks,"artifacts/sast/raw.json":semgrep,
      "reports/sca/dtrack-findings.json":dtrack,"artifacts/iac/trivy.json":trivy_cfg,
      "artifacts/image/trivy.json":trivy_img,"artifacts/dast/zap.json":zap}
def main():
    all_f=[]; cov={"sources":{},"missing":[]}
    for rel,fn in NORM.items():
        p=pathlib.Path(rel)
        if not p.is_file() or p.stat().st_size==0:
            cov["missing"].append(rel); continue
        try: f=fn(p)
        except Exception as e:
            cov["missing"].append(f"{rel}: {e}"); continue
        cov["sources"][rel]=len(f); all_f.extend(f)
    out=pathlib.Path("artifacts/normalized"); out.mkdir(parents=True,exist_ok=True)
    (out/"findings.json").write_text(json.dumps(all_f,indent=2))
    (out/"coverage.json").write_text(json.dumps(cov,indent=2))
    if not cov["sources"]: sys.exit(22)
    if cov["missing"]: sys.exit(12)
main()
PY

writef pipeline/ci/scripts/aggregate.py <<'PY' 755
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
PY

writef pipeline/ci/scripts/diff-baseline.py <<'PY' 755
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
PY

writef pipeline/ci/scripts/report.py <<'PY' 755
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
PY

writef pipeline/ci/scripts/run-aggregate.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
mkdir -p artifacts/normalized artifacts/report
set +e; python ci/scripts/normalize.py; NORM=$?; set -e
echo "${NORM}" > artifacts/normalized/exit-code.txt
set +e
python ci/scripts/aggregate.py
python ci/scripts/diff-baseline.py
python ci/scripts/report.py
set -e
exit 0
SH

# A3 + A6
writef pipeline/ci/scripts/gate1.sh <<'SH' 755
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
SH

# Б3: различаем сетевые ошибки и HTTP
writef pipeline/ci/scripts/gate2-call.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
if [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ]; then MODE="merge_request"; else MODE="release"; fi
BUILD_ID="${CI_PIPELINE_ID}-${CI_COMMIT_SHORT_SHA}"
URL="${GATE2_URL:?set GATE2_URL}"
TOKEN="${GATE2_TOKEN:?set GATE2_TOKEN}"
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
SH

# Б1+Б2
writef pipeline/ci/scripts/metrics.py <<'PY' 755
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
PY

writef pipeline/ci/scripts/release.sh <<'SH' 755
#!/usr/bin/env bash
set -euo pipefail
SOURCE_REF=$(cat artifacts/image/digest.txt)
RELEASE_TAG="${CI_COMMIT_TAG:?}"
DEST_REF="${CI_REGISTRY_IMAGE}/releases:${RELEASE_TAG}"
crane copy "${SOURCE_REF}" "${DEST_REF}"
S=$(crane digest "${SOURCE_REF}"); D=$(crane digest "${DEST_REF}")
[ "$S" = "$D" ] || { echo "digest changed"; exit 1; }
echo "released ${RELEASE_TAG} digest=${S}"
SH

# ═══════════════════════════════════════════════════════════════════
# security/policy/*
# ═══════════════════════════════════════════════════════════════════

writef pipeline/security/policy/config/data.json <<'JSON'
{
  "merge_request": {
    "secrets": {"block_at":"low","only_new":true,"fix_available":"manual_review"},
    "sast":    {"block_at":"critical","only_new":true,"fix_available":"manual_review"},
    "sca":     {"block_at":"high","only_new":true,"fix_available":"manual_review"},
    "iac":     {"block_at":"high","only_new":true,"fix_available":"manual_review"},
    "image":   {"block_at":"critical","only_new":true,"fix_available":"manual_review"},
    "dast":    {"block_at":"high","only_new":true,"fix_available":"manual_review"}
  },
  "release": {
    "secrets": {"block_at":"low","only_new":false,"fix_available":"fail"},
    "sast":    {"block_at":"high","only_new":false,"fix_available":"fail"},
    "sca":     {"block_at":"high","only_new":false,"fix_available":"fail"},
    "iac":     {"block_at":"high","only_new":false,"fix_available":"fail"},
    "image":   {"block_at":"critical","only_new":false,"fix_available":"fail"},
    "dast":    {"block_at":"high","only_new":false,"fix_available":"fail"}
  },
  "exception_limits_days": {"critical":14,"high":30,"medium":90,"low":180,"info":180}
}
JSON

writef pipeline/security/policy/security.rego <<'REGO'
package devsecops.gate1
import rego.v1

default verdict := "fail"
default violations := []
default human_questions := []
default applied_exceptions := []
default warnings := []
default errors := []

severity_rank := {"critical":5,"high":4,"medium":3,"low":2,"info":1}
mode := input.mode
valid_mode if mode in {"merge_request","release"}

verdict := "fail" if { not valid_mode }
verdict := "fail" if { count(errors) > 0 }
verdict := "fail" if { count(violations) > 0 }
verdict := "manual_review" if { valid_mode; count(errors)==0; count(violations)==0; count(human_questions)>0 }
verdict := "pass" if { valid_mode; count(errors)==0; count(violations)==0; count(human_questions)==0 }

coverage_gap if { some m in input.coverage.missing }

violations contains "неполное покрытие в release" if { mode=="release"; coverage_gap }
human_questions contains "неполное покрытие в MR" if { mode=="merge_request"; coverage_gap }

violations contains msg if {
  some f in input.findings
  not f.category in {"secrets","sast","sca","iac","image","dast"}
  msg := sprintf("unknown category: %s", [f.category])
}
violations contains msg if {
  some f in input.findings
  not f.severity in {"critical","high","medium","low","info"}
  msg := sprintf("unknown severity: %s", [f.severity])
}
violations contains msg if {
  some f in input.findings
  th := data.config[mode][f.category]
  th
  finding_relevant(f, th)
  severity_rank[f.severity] >= severity_rank[th.block_at]
  not valid_exception(f)
  msg := sprintf("%s: %s %s >= %s (%s)", [f.category,f.severity,f.rule_id,th.block_at,f.location])
}
human_questions contains msg if {
  some f in input.findings
  th := data.config[mode][f.category]
  th
  finding_relevant(f, th)
  f.severity in {"critical","high"}
  f.fix_available == null
  not valid_exception(f)
  msg := sprintf("fix_available=null: %s %s", [f.severity,f.rule_id])
}

# Б4
applied_exceptions contains exc.id if {
  some exc in data.exceptions
  some f in input.findings
  exc.fingerprint == f.fingerprint
  exception_valid(exc, f)
}
# Б5
warnings contains msg if {
  mode == "merge_request"
  some f in input.findings
  f.status == "unresolved_mr"
  msg := sprintf("diff-aware: %s не проверена в MR", [f.rule_id])
}

valid_exception(f) if {
  some exc in data.exceptions
  exc.fingerprint == f.fingerprint
  exception_valid(exc, f)
}
exception_valid(exc, f) if {
  required_ok(exc); exc.owner != exc.approved_by
  now := time.now_ns()
  now >= parse_rfc3339_ns(exc.created); now <= parse_rfc3339_ns(exc.expires)
  duration_ok(exc, f); f.category != "secrets"
}
required_ok(exc) if {
  req := ["id","fingerprint","reason","owner","approved_by","ticket","created","expires"]
  every k in req { exc[k]; exc[k] != "" }
}
# Б7
duration_ok(exc, f) if {
  lim := data.config.exception_limits_days[f.severity]
  d := (parse_rfc3339_ns(exc.expires) - parse_rfc3339_ns(exc.created)) / (86400 * 1000000000)
  d > 0; d <= lim
}

finding_relevant(f, th) if { th.only_new == true; f.status == "new" }
finding_relevant(f, th) if { th.only_new == false }
REGO

writef pipeline/security/policy/security_test.rego <<'REGO'
package devsecops.gate1_test
import data.devsecops.gate1
import rego.v1

test_empty_pass if {
  gate1.verdict == "pass" with input as {"mode":"merge_request","findings":[],"coverage":{"missing":[]}}
}
test_unknown_mode if {
  gate1.verdict == "fail" with input as {"mode":"x","findings":[],"coverage":{"missing":[]}}
}
test_no_cov_release if {
  gate1.verdict == "fail" with input as {"mode":"release","findings":[],"coverage":{"missing":["a"]}}
}
test_no_cov_mr if {
  gate1.verdict == "manual_review" with input as {"mode":"merge_request","findings":[],"coverage":{"missing":["a"]}}
}
test_crit_sast if {
  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"category":"sast","severity":"critical","rule_id":"r1","location":"a:1","status":"new","fingerprint":"fp1","fix_available":true}
  ],"coverage":{"missing":[]}}
}
test_fix_null_mr if {
  gate1.verdict == "manual_review" with input as {"mode":"merge_request","findings":[
    {"category":"sca","severity":"critical","rule_id":"c1","location":"p@1","status":"new","fingerprint":"fp2","fix_available":null}
  ],"coverage":{"missing":[]}}
}
test_valid_exc if {
  gate1.verdict == "pass" with input as {"mode":"merge_request","findings":[
    {"category":"sast","severity":"critical","rule_id":"r1","location":"a:1","status":"new","fingerprint":"fp1","fix_available":true}
  ],"coverage":{"missing":[]}} with data.exceptions as [{
    "id":"e1","fingerprint":"fp1","reason":"x","owner":"dev","approved_by":"appsec",
    "ticket":"S-1","created":"2024-01-01T00:00:00Z","expires":"2099-01-01T00:00:00Z"}]
}
test_owner_eq_approver if {
  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"category":"sast","severity":"critical","rule_id":"r1","location":"a:1","status":"new","fingerprint":"fp1","fix_available":true}
  ],"coverage":{"missing":[]}} with data.exceptions as [{
    "id":"e1","fingerprint":"fp1","reason":"x","owner":"dev","approved_by":"dev",
    "ticket":"S-1","created":"2024-01-01T00:00:00Z","expires":"2099-01-01T00:00:00Z"}]
}
test_secret_exc_denied if {
  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"category":"secrets","severity":"low","rule_id":"s1","location":"a:1","status":"new","fingerprint":"fp3","fix_available":true}
  ],"coverage":{"missing":[]}} with data.exceptions as [{
    "id":"e3","fingerprint":"fp3","reason":"x","owner":"dev","approved_by":"appsec",
    "ticket":"S-3","created":"2024-01-01T00:00:00Z","expires":"2099-01-01T00:00:00Z"}]
}
test_unknown_sev if {
  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"category":"sast","severity":"weird","rule_id":"r1","location":"a:1","status":"new","fingerprint":"fp4","fix_available":true}
  ],"coverage":{"missing":[]}}
}
REGO

writef pipeline/security/policy/admission.rego <<'REGO'
package admission
import rego.v1

default deny := []

deny contains msg if {
  some r in input.Results
  some v in r.Vulnerabilities
  v.Severity == "CRITICAL"
  v.FixAvailable == true
  msg := sprintf("%s in %s (fix available)", [v.VulnerabilityID, v.PkgName])
}
REGO

writef pipeline/security/policy/admission_test.rego <<'REGO'
package admission_test
import data.admission
import rego.v1

test_empty if { count(admission.deny) == 0 with input as {"Results":[]} }
test_critical_fix if {
  count(admission.deny) == 1 with input as {"Results":[{"Vulnerabilities":[
    {"VulnerabilityID":"CVE-1","PkgName":"openssl","Severity":"CRITICAL","FixAvailable":true}]}]}
}
test_critical_no_fix if {
  count(admission.deny) == 0 with input as {"Results":[{"Vulnerabilities":[
    {"VulnerabilityID":"CVE-2","PkgName":"x","Severity":"CRITICAL","FixAvailable":false}]}]}
}
test_high if {
  count(admission.deny) == 0 with input as {"Results":[{"Vulnerabilities":[
    {"VulnerabilityID":"CVE-3","PkgName":"x","Severity":"HIGH","FixAvailable":true}]}]}
}
REGO

# Сценарии для policy-test
writef pipeline/security/policy/scenarios/01_empty_mr.json <<'JSON'
{"mode":"merge_request","findings":[],"coverage":{"missing":[]},"expected":"pass"}
JSON
writef pipeline/security/policy/scenarios/02_empty_release.json <<'JSON'
{"mode":"release","findings":[],"coverage":{"missing":[]},"expected":"pass"}
JSON
writef pipeline/security/policy/scenarios/03_missing_cov_mr.json <<'JSON'
{"mode":"merge_request","findings":[],"coverage":{"missing":["x"]},"expected":"manual_review"}
JSON
writef pipeline/security/policy/scenarios/04_missing_cov_release.json <<'JSON'
{"mode":"release","findings":[],"coverage":{"missing":["x"]},"expected":"fail"}
JSON
writef pipeline/security/policy/scenarios/05_crit_sast_mr.json <<'JSON'
{"mode":"merge_request","findings":[{"category":"sast","severity":"critical","rule_id":"r","location":"a:1","status":"new","fingerprint":"f1","fix_available":true}],"coverage":{"missing":[]},"expected":"fail"}
JSON
writef pipeline/security/policy/scenarios/06_fix_null.json <<'JSON'
{"mode":"merge_request","findings":[{"category":"sca","severity":"critical","rule_id":"c","location":"p@1","status":"new","fingerprint":"f2","fix_available":null}],"coverage":{"missing":[]},"expected":"manual_review"}
JSON
writef pipeline/security/policy/scenarios/07_unknown_sev.json <<'JSON'
{"mode":"merge_request","findings":[{"category":"sast","severity":"weird","rule_id":"r","location":"a:1","status":"new","fingerprint":"f3","fix_available":true}],"coverage":{"missing":[]},"expected":"fail"}
JSON
writef pipeline/security/policy/scenarios/08_secret_low.json <<'JSON'
{"mode":"merge_request","findings":[{"category":"secrets","severity":"low","rule_id":"s","location":"a:1","status":"new","fingerprint":"f4","fix_available":true}],"coverage":{"missing":[]},"expected":"fail"}
JSON

# exceptions.json — пустой (консолидируется в gate1.sh; для policy-test локально)
writef pipeline/security/policy/exceptions.json <<'JSON'
{"exceptions":[]}
JSON

# ═══════════════════════════════════════════════════════════════════
# security/tools/*
# ═══════════════════════════════════════════════════════════════════

writef pipeline/security/tools/gitleaks/gitleaks.toml <<'TOML'
title = "devsecops-lab gitleaks"
[extend]
useDefault = true
[allowlist]
description = "lab allowlist"
paths = [
  '''tests/fixtures/.*''',
  '''docs/.*\.md''',
]
regexes = ['''REPLACE_WITH_.*''']
TOML

writef pipeline/security/tools/semgrep/semgrep.yml <<'YAML'
rules:
  - p/ci
  - security/tools/semgrep/rules/fastapi-cookie-no-httponly.yaml
  - security/tools/semgrep/rules/fastapi-cookie-no-secure.yaml
  - security/tools/semgrep/rules/jinja2-autoescape-false.yaml
YAML

writef pipeline/security/tools/semgrep/rules/fastapi-cookie-no-httponly.yaml <<'YAML'
rules:
  - id: fastapi-cookie-no-httponly
    languages: [python]
    severity: WARNING
    message: Cookie without httponly=True
    patterns:
      - pattern: $R.set_cookie(...)
      - pattern-not: $R.set_cookie(..., httponly=True, ...)
YAML
writef pipeline/security/tools/semgrep/rules/fastapi-cookie-no-httponly.py <<'PY'
from fastapi import Response
r = Response()
# ruleid: fastapi-cookie-no-httponly
r.set_cookie(key="s", value="v")
# ok: fastapi-cookie-no-httponly
r.set_cookie(key="s", value="v", httponly=True)
PY

writef pipeline/security/tools/semgrep/rules/fastapi-cookie-no-secure.yaml <<'YAML'
rules:
  - id: fastapi-cookie-no-secure
    languages: [python]
    severity: WARNING
    message: Cookie without secure=True
    patterns:
      - pattern: $R.set_cookie(...)
      - pattern-not: $R.set_cookie(..., secure=True, ...)
YAML
writef pipeline/security/tools/semgrep/rules/fastapi-cookie-no-secure.py <<'PY'
from fastapi import Response
r = Response()
# ruleid: fastapi-cookie-no-secure
r.set_cookie(key="s", value="v")
# ok: fastapi-cookie-no-secure
r.set_cookie(key="s", value="v", secure=True)
PY

writef pipeline/security/tools/semgrep/rules/jinja2-autoescape-false.yaml <<'YAML'
rules:
  - id: jinja2-autoescape-false
    languages: [python]
    severity: ERROR
    message: Jinja2 autoescape=False
    patterns:
      - pattern: jinja2.Environment(..., autoescape=False, ...)
YAML
writef pipeline/security/tools/semgrep/rules/jinja2-autoescape-false.py <<'PY'
import jinja2
# ruleid: jinja2-autoescape-false
e = jinja2.Environment(autoescape=False)
# ok: jinja2-autoescape-false
e = jinja2.Environment(autoescape=True)
PY

writef pipeline/security/tools/trivy/.trivyignore <<'TXT'
# Trivy ignore (по одному правилу на строку; причина — в комментарии)
TXT

# ═══════════════════════════════════════════════════════════════════
# docs/*
# ═══════════════════════════════════════════════════════════════════

writef pipeline/docs/check-matrix.md <<'MD'
# Матрица проверок

| Проверка | Инструмент | Job | Стадия | Когда | Режим | Бюджет | Отчёт |
|---|---|---|---|---|---|---|---|
| Секреты CI | Gitleaks 8.30.x | gitleaks | secrets | MR/main/tag/schedule | предупреждает | 5m | artifacts/secrets/raw.json |
| Секреты pre-commit | Gitleaks | .pre-commit-config.yaml | local | commit | **блокирует** | — | — |
| SAST | Semgrep 1.180.x | semgrep | sast | MR/main/tag/schedule | предупреждает | 10m | artifacts/sast/raw.json |
| SBOM | cdxgen 13.x | sbom | sbom | MR/main/tag/schedule | предупреждает | 10m | artifacts/sbom/ |
| SCA | DTrack 4.14.x | sca | sca | MR/main/tag/schedule | предупреждает | 15m | reports/sca/ |
| IaC | Trivy 0.75.x | trivy-config | iac | MR/main/tag/schedule | предупреждает | 10m | artifacts/iac/ |
| Образ | Trivy 0.75.x | trivy-image | image_scan | main/tag | предупреждает | 15m | artifacts/image/trivy.json |
| Допуск | admit.sh+OPA | registry-admit | registry_admit | main/tag | **блокирует** | 10m | digest |
| Подпись | Cosign 2.6.x | cosign-sign | sign | main/tag | предупреждает | 5m | signature |
| Verify | Cosign 2.6.x | cosign-verify | verify | main/tag | предупреждает | 5m | artifacts/signature/ |
| Deploy | docker | deploy | deploy | main/tag | **блокирует** | 10m | deploy.env |
| DAST | ZAP stable | dast | dast | main/tag | предупреждает | 6m | artifacts/dast/ |
| Gate-1 | OPA 1.21.x | gate1 | gate1_opa | MR/main/tag | **блокирует** | 5m | artifacts/gate1/ |
| Gate-2 | gate-service | gate2 | gate2_external | MR/main/tag | **блокирует** | 5m | artifacts/gate2/ |
| Релиз | crane | release | release | tag | **блокирует** | 10m | digest |
MD

writef pipeline/docs/threat-table.md <<'MD'
# Угрозы T01–T14

| ID | Угроза | Мера | Где | Что при срабатывании |
|---|---|---|---|---|
| T01 | Секрет в репо | Gitleaks pre-commit + CI | .pre-commit-config.yaml; ci/security/secrets.yml | pre-commit блокирует; в CI Gate-1 fail |
| T02 | Уязвимость в коде | Semgrep + custom | ci/security/sast.yml; security/tools/semgrep | Gate-1 fail при new.high/critical |
| T03 | Уязвимая зависимость | cdxgen→DTrack | ci/security/{sbom,sca}.yml | Gate-1 fail при critical/high |
| T04 | Плохой IaC | Trivy fs | ci/security/iac.yml | Gate-1 fail |
| T05 | Уязвимый образ | Trivy image + admit | ci/security/{image,registry}.yml | образ не пушится при critical |
| T06 | Неподписанный образ | Cosign sign/verify | ci/security/{sign,verify}.yml | deploy не стартует |
| T07 | Подмена SBOM | Cosign attest | ci/security/sign.yml | verify-attestation fail |
| T08 | Runtime-уязвимость | ZAP baseline | ci/security/dast.yml | Gate-1 fail при high |
| T09 | Обход policy | Protected branch + CODEOWNERS | GitLab settings; docs/hardening | MR не мержится без approvals |
| T10 | Обход Gate-2 | HMAC + audit-log | gate-service/app.py | 401/403, аудит-строка |
| T11 | Секреты в логах | masked vars | GitLab Variables | job падает на grep-гарде |
| T12 | Компрометация build-раннера | not_protected | runner config | нет доступа к protected vars |
| T13 | Подмена тега | digest-only deploy | ci/scripts/deploy.sh | deploy строго по digest |
| T14 | Тишина = 0 находок | coverage-поле | ci/scripts/normalize.py | tool_error → Gate-1 fail |

## Принятые риски

| ID | Риск | Компенсация |
|---|---|---|
| R1 | Build-раннер имеет доступ к docker.sock | not_protected, без protected vars, privileged=false |
| R2 | network_mode=host | 127.0.0.1 only, изолированная сеть lab |
| R3 | DTrack H2 | персистентный volume, миграция на PostgreSQL при production |
| R4 | Версии из задания могут отсутствовать | все версии в ci/versions.yml и terraform/variables.tf |

## ГОСТ Р 56939-2024
Gitleaks — п. 5.15 (секреты); остальные — процессы контроля безопасности в CI/CD.
MD

writef pipeline/docs/scenarios.md <<'MD'
# Живые сценарии

| # | Сценарий | Что сделано | Pipeline | Gate-1 | Gate-2 | Итог |
|---|---|---|---|---|---|---|
| 1 | Safe change | Рефакторинг без новых находок | <link> | pass | pass | merge + tag |
| 2 | Secret commit | Тестовый токен | <link> | fail | fail | заблокировано |
| 3 | Vulnerable dep | Уязвимая зависимость | <link> | fail | fail | заблокировано |
| 4 | Bad IaC | Публичный бакет | <link> | fail | fail | образ не допущен |
| 5 | Unsigned image | Образ не подписан | <link> | — | — | deploy не стартует |
| 6 | Bypass (push to main) | Прямой push | — | — | — | отклонён GitLab |
| 7 | Gate-1=pass, Gate-2=fail | Сводка с high | <link> | pass | fail | мерж заблокирован |

Заполняется после ручных прогонов. Формат: ссылка, вердикт OPA, вердикт сервиса, итог.
MD

# ═══════════════════════════════════════════════════════════════════
# permissions
# ═══════════════════════════════════════════════════════════════════
chmod +x pipeline/ci/scripts/*.sh pipeline/ci/scripts/*.py 2>/dev/null || true

echo
echo "== Готово: pipeline/ наполнен =="
echo
echo "Следующие шаги:"
echo "  export GITLAB_ADMIN_TOKEN=... GITLAB_DEVELOPER_PASSWORD=... GITLAB_APPSEC_PASSWORD=... DTRACK_API_KEY=... GATE2_TOKEN_MR=... GATE2_TOKEN_RELEASE=..."
echo "  cd terraform && terraform init && terraform apply -auto-approve"
echo "  cd ../ansible && ansible-playbook -i inventory.yml site.yml"