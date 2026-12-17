#!/usr/bin/env bash
set -euo pipefail
# L8: остановить Gate-2, прогнать MR (fail-open), затем тег (fail-closed)
# Требует docker на хосте.

echo "=== Останавливаем lab-gate-service ==="
docker stop lab-gate-service
sleep 2
docker ps --filter name=lab-gate-service --format 'table {{.Names}}\t{{.Status}}'

echo
echo "=== Прогоняем MR ==="
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git checkout -b scenario/L8-gate2-down
echo "" >> README.md
git commit -am "L8: trigger MR while Gate-2 is down"
git push -u origin scenario/L8-gate2-down

echo
echo "Создай MR: http://gitlab.local:8080/devsecops/devsecops-lab/-/merge_requests/new?merge_request[source_branch]=scenario/L8-gate2-down"
echo
echo "Ожидается (MR): gate2 = manual_review (exit 30, жёлтый), конвейер НЕ красный"
echo "  - gate2-call.sh: retry 3 раза (fail) → fail-open → decision=manual_review, exit 30"
echo "  - allow_failure: exit_codes: [30] → job жёлтый"
echo
echo "После того как MR-пайплайн отработал:"
echo "  1) посмотри вердикт Gate-2 в артефакте:"
echo "     curl -sS -H \"PRIVATE-TOKEN: \$GITLAB_ADMIN_TOKEN\" \\"
echo "       \"http://gitlab.local:8080/api/v4/projects/2/jobs/<gate2_job_id>/artifacts/artifacts/gate2/decision.json\""
echo "     ожидается: {\"verdict\":\"manual_review\",\"error\":\"service unavailable (fail-open)\"}"
echo
echo "  2) подними Gate-2 обратно:"
echo "     docker start lab-gate-service"
echo
echo "  3) удали/закрой MR scenario/L8-gate2-down (или оставь — не важен)"