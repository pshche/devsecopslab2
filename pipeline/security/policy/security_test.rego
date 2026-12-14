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
