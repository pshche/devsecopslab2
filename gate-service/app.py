#!/usr/bin/env python3
"""Gate-2: внешний сервис контрольной точки (см. блок 9).
POST /api/v1/decisions — принять сводку, вынести вердикт.
GET  /api/v1/decisions/{build_id} — получить сохранённый вердикт.
Bearer-токены: MR и release; MR-токен не выносит решения по release.
Хранение: память + JSONL-журнал.
"""
import hmac, json, os, re, sys, threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN_MR = os.environ["GATE2_TOKEN_MR"]
TOKEN_RELEASE = os.environ["GATE2_TOKEN_RELEASE"]
AUDIT_LOG = os.environ.get("GATE2_AUDIT_LOG", "/var/log/gate2/audit.log")

_lock = threading.Lock()
_decisions: dict = {}
_raw_inputs: dict = {}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _check_token(header):
    if not header or not header.startswith("Bearer "):
        return None
    provided = header.removeprefix("Bearer ").strip()
    if hmac.compare_digest(provided, TOKEN_MR):
        return "mr"
    if hmac.compare_digest(provided, TOKEN_RELEASE):
        return "release"
    return None


def _validate_payload(p):
    for key in ("build_id", "gate", "sha", "ref"):
        if key not in p or not isinstance(p[key], str) or not p[key]:
            return f"missing or invalid field: {key}"
    if p["gate"] not in ("merge_request", "release"):
        return "gate must be merge_request or release"
    counts = p.get("counts")
    if not isinstance(counts, dict):
        return "counts must be an object"
    for sev in ("critical", "high", "medium", "low", "unknown"):
        if sev not in counts or not isinstance(counts[sev], int):
            return f"counts.{sev} must be integer"
    if not isinstance(p.get("secrets"), int):
        return "secrets must be integer"
    if not isinstance(p.get("missing_checks"), list):
        return "missing_checks must be a list"
    return None


def _decide(p):
    gate = p["gate"]
    counts = p["counts"]
    secrets = p["secrets"]
    missing = p["missing_checks"]
    checks, violations, questions = [], [], []

    checks.append({"name": "no_critical", "ok": counts["critical"] == 0})
    if counts["critical"] > 0:
        violations.append(f"critical findings: {counts['critical']}")

    checks.append({"name": "no_unknown", "ok": counts["unknown"] == 0})
    if counts["unknown"] > 0:
        violations.append(f"unknown severity findings: {counts['unknown']}")

    checks.append({"name": "no_secrets", "ok": secrets == 0})
    if secrets > 0:
        violations.append(f"secret findings: {secrets}")

    checks.append({"name": "full_coverage", "ok": len(missing) == 0})
    if missing:
        msg = f"missing checks: {', '.join(missing)}"
        (questions if gate == "merge_request" else violations).append(msg)

    if gate == "release":
        checks.append({"name": "no_high_release", "ok": counts["high"] == 0})
        if counts["high"] > 0:
            violations.append(f"high findings: {counts['high']}")

    if violations:
        verdict = "fail"
    elif questions:
        verdict = "manual_review"
    else:
        verdict = "pass"

    return {
        "build_id": p["build_id"], "gate": gate, "sha": p["sha"], "ref": p["ref"],
        "verdict": verdict, "checks": checks,
        "violations": violations, "questions": questions, "decided_at": _now(),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "gate2/1.0"

    def _send(self, status, body):
        data = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self):
        kind = _check_token(self.headers.get("Authorization"))
        if kind is None:
            self._send(401, {"error": "missing or bad bearer token"})
            return None
        return kind

    def do_POST(self):
        if self.path != "/api/v1/decisions":
            self._send(404, {"error": "not found"}); return
        kind = self._auth()
        if kind is None:
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1_000_000:
            self._send(400, {"error": "invalid body size"}); return
        try:
            payload = json.loads(self.rfile.read(length).decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send(400, {"error": "invalid json"}); return
        err = _validate_payload(payload)
        if err:
            self._send(400, {"error": err}); return
        if payload["gate"] == "release" and kind != "release":
            self._send(403, {"error": "mr token cannot decide release"}); return

        build_id = payload["build_id"]
        canonical = _canonical(payload)
        with _lock:
            if build_id in _decisions:
                if _canonical(_raw_inputs[build_id]) == canonical:
                    self._send(200, _decisions[build_id]); return
                self._send(409, {"error": "build_id already decided with different payload"}); return
            decision = _decide(payload)
            _decisions[build_id] = decision
            _raw_inputs[build_id] = payload
            os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
            with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(decision, ensure_ascii=False) + "\n")
        self._send(201, decision)

    def do_GET(self):
        m = re.fullmatch(r"/api/v1/decisions/([A-Za-z0-9._-]+)", self.path)
        if not m:
            self._send(404, {"error": "not found"}); return
        if self._auth() is None:
            return
        with _lock:
            decision = _decisions.get(m.group(1))
        if decision is None:
            self._send(404, {"error": "not found"}); return
        self._send(200, decision)

    def log_message(self, fmt, *args):
        pass


def main():
    port = int(os.environ.get("GATE2_PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"gate2: listening on :{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
