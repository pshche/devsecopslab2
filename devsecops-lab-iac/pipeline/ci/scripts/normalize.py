#!/usr/bin/env python3
"""
Нормализатор под контракт docs/finding-model.md v1.
- check: secrets | sast | sca | iac | container | dast
- layer: static | iac | container | runtime
- location: объект (file/line, component/version, url/method)
- sources: [{"tool": ..., "raw_ref": ...}]
- fix_available, kev: обязательные
"""
import hashlib, json, os, pathlib, re, sys

SCHEMA = "1.0"

def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def mk(tool, tv, check, layer, rule_id, title, location: dict,
       raw_ref="", cve=None, cvss=None, fix_available=None, kev=False,
       severity=None):
    loc_str = json.dumps(location, sort_keys=True, ensure_ascii=False)
    return {
        "schema_version": SCHEMA,
        "fingerprint": sha(f"{check}|{rule_id}|{loc_str}|{title}"),
        "tool": tool,
        "tool_version": tv,
        "check": check,
        "layer": layer,
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "location": location,
        "fix_available": fix_available,
        "kev": kev,
        "sources": [{"tool": tool, "raw_ref": raw_ref}],
        "cve": cve,
        "cvss": cvss,
        "commit_sha": os.environ.get("CI_COMMIT_SHA", ""),
        "image_digest": None,
        "status": None,
    }

# ── Gitleaks ──────────────────────────────────────────────────────────
def gitleaks(p: pathlib.Path):
    raw = json.loads(p.read_text())
    if not isinstance(raw, list):
        raise ValueError("gitleaks: not a list")
    out = []
    for i, item in enumerate(raw):
        rule = item.get("RuleID", "unknown")
        f = item.get("File", "unknown")
        line = item.get("StartLine", 0)
        loc = {"file": f, "line": line, "commit": item.get("Commit", "")}
        out.append(mk(
            "gitleaks", "8.30.x", "secrets", "static", rule,
            f"secret {rule}", loc, raw_ref=f"{p}#[{i}]",
            severity="high", fix_available=None, kev=False,
        ))
    return out

# ── Semgrep ───────────────────────────────────────────────────────────
def semgrep(p: pathlib.Path):
    raw = json.loads(p.read_text())
    results = raw.get("results")
    if results is None:
        raise ValueError("semgrep: no results")
    sev_map = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    out = []
    for i, r in enumerate(results):
        cid = r.get("check_id", "unknown")
        extra = r.get("extra", {})
        sev = sev_map.get(extra.get("severity", "WARNING"), "medium")
        loc = {"file": r.get("path", "?"), "line": r.get("start", {}).get("line", 0)}
        out.append(mk(
            "semgrep", "1.142.x", "sast", "static", cid,
            extra.get("message", cid)[:200], loc,
            raw_ref=f"{p}#results[{i}]",
            severity=sev, fix_available=None, kev=False,
        ))
    return out

# ── Dependency-Track ──────────────────────────────────────────────────
def dtrack(p: pathlib.Path):
    raw = json.loads(p.read_text())
    if not isinstance(raw, list):
        raise ValueError("dtrack: not a list")
    sev_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
               "LOW": "low", "INFO": "info"}
    out = []
    for i, item in enumerate(raw):
        vuln = item.get("vulnerability", {})
        comp = item.get("component", {})
        sev = sev_map.get(vuln.get("severity", "INFO"), "info")
        # fix_available: True если есть fixedVersion, False если нет для critical/high, иначе None
        if vuln.get("fixedVersion"):
            fa = True
        elif sev in ("critical", "high"):
            fa = False
        else:
            fa = None
        loc = {
            "component": comp.get("name", "?"),
            "version": comp.get("version", "?"),
            "purl": comp.get("purl"),
        }
        vid = vuln.get("vulnId", "unknown")
        out.append(mk(
            "dependency-track", "4.14.x", "sca", "static", vid,
            f"SCA {vid} in {comp.get('name', '?')}", loc,
            raw_ref=f"{p}#[{i}]",
            cve=vid if str(vid).startswith("CVE-") else None,
            cvss=vuln.get("cvssV3BaseScore"),
            severity=sev, fix_available=fa, kev=bool(vuln.get("kev")),
        ))
    return out

# ── Trivy config (IaC) ────────────────────────────────────────────────
def trivy_cfg(p: pathlib.Path):
    raw = json.loads(p.read_text())
    results = raw.get("Results")
    if results is None:
        raise ValueError("trivy-config: no Results")
    sev_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    out = []
    for res in results:
        target = res.get("Target", "?")
        for mis in res.get("Misconfigurations", []):
            sev = sev_map.get(mis.get("Severity", "LOW"), "low")
            loc = {
                "file": target,
                "resource": mis.get("CauseMetadata", {}).get("Resource", ""),
            }
            out.append(mk(
                "trivy-config", "0.75.x", "iac", "iac",
                mis.get("ID", "unknown"),
                mis.get("Title", "IaC misconfig")[:200], loc,
                raw_ref=f"{p}#Results[{target}]",
                severity=sev, fix_available=None, kev=False,
            ))
    return out

# ── Trivy image ───────────────────────────────────────────────────────
def trivy_img(p: pathlib.Path):
    raw = json.loads(p.read_text())
    results = raw.get("Results")
    if results is None:
        raise ValueError("trivy-image: no Results")
    sev_map = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    out = []
    for res in results:
        target = res.get("Target", "?")
        for v in res.get("Vulnerabilities", []):
            sev = sev_map.get(v.get("Severity", "LOW"), "low")
            fa = v.get("FixedVersion") is not None
            loc = {
                "component": v.get("PkgName", "?"),
                "version": v.get("InstalledVersion", "?"),
                "target": target,
            }
            vid = v.get("VulnerabilityID", "unknown")
            out.append(mk(
                "trivy-image", "0.75.x", "container", "container", vid,
                f"{vid} in {v.get('PkgName')}", loc,
                raw_ref=f"{p}#Results[{target}]",
                cve=vid, severity=sev, fix_available=fa, kev=False,
            ))
    return out

# ── ZAP ───────────────────────────────────────────────────────────────
def zap(p: pathlib.Path):
    raw = json.loads(p.read_text())
    sites = raw.get("site")
    if sites is None:
        raise ValueError("zap: no site")
    sev_map = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}
    out = []
    for site in sites:
        for i, alert in enumerate(site.get("alerts", [])):
            risk = alert.get("riskdesc", "").split(" ")[0]
            sev = sev_map.get(risk, "info")
            inst = alert.get("instances", [{}])[0]
            loc = {"url": inst.get("uri", "?"), "method": inst.get("method", "?")}
            out.append(mk(
                "zap", "stable", "dast", "runtime",
                alert.get("pluginid", "unknown"),
                alert.get("name", "DAST alert")[:200], loc,
                raw_ref=f"{p}#site[{site.get('name')}].alerts[{i}]",
                severity=sev, fix_available=None, kev=False,
            ))
    return out

NORM = {
    "artifacts/secrets/raw.json": gitleaks,
    "artifacts/sast/raw.json": semgrep,
    "reports/sca/dtrack-findings.json": dtrack,
    "artifacts/iac/trivy.json": trivy_cfg,
    "artifacts/image/trivy.json": trivy_img,
    "artifacts/dast/zap.json": zap,
}

def main():
    all_findings = []
    coverage = {"sources": {}, "missing": []}
    for rel, fn in NORM.items():
        p = pathlib.Path(rel)
        if not p.is_file() or p.stat().st_size == 0:
            coverage["missing"].append(rel)
            continue
        try:
            findings = fn(p)
        except Exception as e:
            coverage["missing"].append(f"{rel}: {e}")
            continue
        coverage["sources"][rel] = len(findings)
        all_findings.extend(findings)

    out_dir = pathlib.Path("artifacts/normalized")
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(all_findings, indent=2, ensure_ascii=False)
    (out_dir / "findings.json").write_text(payload, encoding="utf-8")
    (out_dir / "coverage.json").write_text(json.dumps(coverage, indent=2), encoding="utf-8")

    # reports/security/normalized-findings.json — дополнительно
    rs = pathlib.Path("reports/security")
    rs.mkdir(parents=True, exist_ok=True)
    (rs / "normalized-findings.json").write_text(payload, encoding="utf-8")

    print(f"normalize: {len(all_findings)} findings; missing: {len(coverage['missing'])}")
    if not coverage["sources"]:
        sys.exit(22)
    if coverage["missing"]:
        sys.exit(12)

if __name__ == "__main__":
    main()