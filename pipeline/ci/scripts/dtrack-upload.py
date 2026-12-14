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
