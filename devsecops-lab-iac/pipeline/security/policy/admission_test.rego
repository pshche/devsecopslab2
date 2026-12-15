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
