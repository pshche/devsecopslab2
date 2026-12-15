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
