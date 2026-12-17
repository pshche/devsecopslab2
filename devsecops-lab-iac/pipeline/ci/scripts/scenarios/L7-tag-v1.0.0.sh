#!/usr/bin/env bash
set -euo pipefail
# L7: тег v1.0.0 на main → проходят оба гейта, digest публикуется в releases
# Предусловия:
#   - Cosign ключи заданы в protected vars (COSIGN_PRIVATE_KEY, COSIGN_PASSWORD)
#   - baseline принят (иначе gate1 упадёт на всех находках main)
#   - L4a merge закрыл известные находки или есть действующие исключения
cd /tmp/devsecops-lab-semgrep
git checkout main && git pull

# проверить, что baseline есть
if [ ! -s security/baseline/findings.json ]; then
  echo "WARN: security/baseline/findings.json пуст — gate1 даст fail. Сначала прими baseline через MR (см. docs/baseline.md)"
fi

# проверить, что защита тегов разрешает push (Maintainer)
git tag -a v1.0.0 -m "L7: release 1.0.0 (after fixes / exceptions)"
git push origin v1.0.0

echo
echo "Ожидается: pipeline на теге v1.0.0:"
echo "  - sign: cosign-sign + cosign-attest-sbom (нужны защищённые vars)"
echo "  - verify: cosign-verify (подпись + аттестация)"
echo "  - deploy: docker run по digest (порт уникальный, APP_VERSION=SHA)"
echo "  - dast: ZAP baseline"
echo "  - aggregate + gate1 + gate2 = pass"
echo "  - release: crane copy → lab-registry:5000/devsecops/devsecops-lab/releases:v1.0.0"
echo
echo "Проверить результат:"
echo "  curl -sS -H \"PRIVATE-TOKEN: \$GITLAB_ADMIN_TOKEN\" \\"
echo "    \"http://gitlab.local:8080/api/v4/projects/2/pipelines?ref=v1.0.0&per_page=1\" | python3 -m json.tool"
echo
echo "Проверить digest:"
echo "  docker run --rm --network devsecops-lab alpine:3.20 sh -c '"
echo "    apk add --no-cache curl >/dev/null && curl -sS http://lab-registry:5000/v2/devsecops/devsecops-lab/releases/tags/list'"