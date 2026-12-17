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

# неизвестный класс проверки
violations contains msg if {
  some f in input.findings
  not f.check in {"secrets","sast","sca","iac","container","dast"}
  msg := sprintf("unknown check: %s", [f.check])
}

# неизвестная критичность
violations contains msg if {
  some f in input.findings
  not f.severity in {"critical","high","medium","low","info"}
  msg := sprintf("unknown severity: %s", [f.severity])
}

# порог по check
violations contains msg if {
  some f in input.findings
  th := data.config[mode][f.check]
  th
  finding_relevant(f, th)
  severity_rank[f.severity] >= severity_rank[th.block_at]
  not valid_exception(f)
  msg := sprintf("%s: %s %s >= %s (%s)", [f.check,f.severity,f.rule_id,th.block_at,f.location])
}

# fix_available=null → manual_review
human_questions contains msg if {
  some f in input.findings
  th := data.config[mode][f.check]
  th
  finding_relevant(f, th)
  f.severity in {"critical","high"}
  f.fix_available == null
  not valid_exception(f)
  msg := sprintf("fix_available=null: %s %s", [f.severity,f.rule_id])
}

# applied_exceptions
applied_exceptions contains exc.id if {
  some exc in data.exceptions
  some f in input.findings
  exc.fingerprint == f.fingerprint
  exception_valid(exc, f)
}

# warnings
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
  required_ok(exc)
  exc.owner != exc.approved_by
  now := time.now_ns()
  now >= parse_rfc3339_ns(exc.created)
  now <= parse_rfc3339_ns(exc.expires)
  duration_ok(exc, f)
  f.check != "secrets"
}

required_ok(exc) if {
  req := ["id","fingerprint","reason","owner","approved_by","ticket","created","expires"]
  every k in req { exc[k]; exc[k] != "" }
}

duration_ok(exc, f) if {
  lim := data.config.exception_limits_days[f.severity]
  d := (parse_rfc3339_ns(exc.expires) - parse_rfc3339_ns(exc.created)) / (86400 * 1000000000)
  d > 0
  d <= lim
}

finding_relevant(f, th) if { th.only_new == true; f.status == "new" }
finding_relevant(f, th) if { th.only_new == false }