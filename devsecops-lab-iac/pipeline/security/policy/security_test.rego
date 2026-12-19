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
    {"check":"sast","severity":"critical","rule_id":"r1","location":{"file":"a","line":1},"status":"new","fingerprint":"fp1","fix_available":true}
  ],"coverage":{"missing":[]}}
}

test_fix_null_mr if {
  gate1.verdict == "manual_review" with input as {"mode":"merge_request","findings":[
    {"check":"sca","severity":"critical","rule_id":"c1","location":{"component":"p","version":"1"},"status":"new","fingerprint":"fp2","fix_available":null}
  ],"coverage":{"missing":[]}}
}

# Исключение валидно: created = вчера, expires = +10 дней (<= 14 для critical)
test_valid_exc if {
  now := time.now_ns()
  created := time.format(time.add_date(now, 0, 0, -1))
  expires := time.format(time.add_date(now, 0, 0, 10))

  gate1.verdict == "pass" with input as {"mode":"merge_request","findings":[
    {"check":"sast","severity":"critical","rule_id":"r1","location":{"file":"a","line":1},"status":"new","fingerprint":"fp1","fix_available":true}
  ],"coverage":{"missing":[]}} with data.exceptions as [{
    "id":"e1","fingerprint":"fp1","reason":"x","owner":"dev","approved_by":"appsec",
    "ticket":"S-1","created":created,"expires":expires}]
}

# Невалидно: owner == approved_by (даже при валидном сроке)
test_owner_eq_approver if {
  now := time.now_ns()
  created := time.format(time.add_date(now, 0, 0, -1))
  expires := time.format(time.add_date(now, 0, 0, 10))

  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"check":"sast","severity":"critical","rule_id":"r1","location":{"file":"a","line":1},"status":"new","fingerprint":"fp1","fix_available":true}
  ],"coverage":{"missing":[]}} with data.exceptions as [{
    "id":"e1","fingerprint":"fp1","reason":"x","owner":"dev","approved_by":"dev",
    "ticket":"S-1","created":created,"expires":expires}]
}

# Невалидно: secrets не может быть исключён (даже при валидном сроке)
test_secret_exc_denied if {
  now := time.now_ns()
  created := time.format(time.add_date(now, 0, 0, -1))
  expires := time.format(time.add_date(now, 0, 0, 10))

  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"check":"secrets","severity":"low","rule_id":"s1","location":{"file":"a","line":1},"status":"new","fingerprint":"fp3","fix_available":true}
  ],"coverage":{"missing":[]}} with data.exceptions as [{
    "id":"e3","fingerprint":"fp3","reason":"x","owner":"dev","approved_by":"appsec",
    "ticket":"S-3","created":created,"expires":expires}]
}

test_unknown_sev if {
  gate1.verdict == "fail" with input as {"mode":"merge_request","findings":[
    {"check":"sast","severity":"weird","rule_id":"r1","location":{"file":"a","line":1},"status":"new","fingerprint":"fp4","fix_available":true}
  ],"coverage":{"missing":[]}}
}