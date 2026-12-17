#!/usr/bin/env bash
set -euo pipefail
# L8 (вторая часть): остановить Gate-2, создать тег → release fail (fail-closed)

echo "=== Останавливаем lab-gate-service ==="
docker stop lab-gate-service
sleep 2
docker ps --filter name=lab-gate-service --format 'table {{.Names}}\t{{.Status}}'

cd /tmp/devsecops-lab-semgrep
git checkout main && git pull
git tag -a v0.9.9-gate2down -m "L8: tag while Gate-2 is down"
git push origin v0.9.9-gate2down

echo
echo "Ожидается (тег): gate2 = fail (exit 1, красный), release НЕ выполняется"
echo "  - gate2-call.sh: retry 3 раза (fail) → fail-closed → decision=fail, exit 1"
echo "  - release needs gate2 (не launch, потому что gate2 fail)"
echo "  - в реестре releases:v0.9.9-gate2down отсутствует"
echo
echo "После того как тег-пайплайн отработал — подними Gate-2:"
echo "  docker start lab-gate-service"
echo
echo "И удали тег (чтобы не загрязнять releases):"
echo "  git tag -d v0.9.9-gate2down && git push origin :refs/tags/v0.9.9-gate2down"