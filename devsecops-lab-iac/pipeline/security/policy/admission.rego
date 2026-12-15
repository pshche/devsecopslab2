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
