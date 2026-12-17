markdown

# Живые сценарии L1–L9

Запускать из корня клона GitLab-репо (`/tmp/devsecops-lab-semgrep`).
Требуется `GITLAB_ADMIN_TOKEN`.
Инструкция по проведению живых сценариев для блока 10 задания.
Каждый сценарий — отдельный MR или тег. Результат записывается в `docs/scenarios.md`.

## 0. Общие предусловия

### 0.1. Переменные окружения

```bash
export GITLAB_ADMIN_TOKEN="glpat-..."          # PAT с scope api, роль Admin
export GITLAB_URL="http://gitlab.local:8080"
export PROJECT_ID=2
export PIPE_IDS=""                              # для сбора id пайплайнов по ходу
0.2. Клон репозитория и базовые настройки
bash
cd /tmp
rm -rf devsecops-lab-semgrep
git clone "http://oauth2:${GITLAB_ADMIN_TOKEN}@gitlab.local:8080/devsecops/devsecops-lab.git" devsecops-lab-semgrep
cd devsecops-lab-semgrep
git config user.email "tester@local"
git config user.name "Scenario Tester"
git checkout main && git pull
0.3. Что должно быть готово к сценариям
Перед стартом убедись, что:

Что	Проверка
main содержит приложение (app/, Dockerfile, requirements.txt, deploy/)	ls app deploy Dockerfile requirements.txt
Pipeline на main — зелёный (или red из-за известных находок)	curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" "$GITLAB_URL/api/v4/projects/$PROJECT_ID/pipelines?ref=main&per_page=1"
security/baseline/findings.json — принят через MR	cat security/baseline/findings.json | head -5 (не пусто)
Cosign ключи в protected vars	Settings → CI/CD → Variables: COSIGN_PRIVATE_KEY, COSIGN_PASSWORD
Gate-2 сервис отвечает	docker run --rm --network devsecops-lab alpine:3.20 sh -c 'apk add curl >/dev/null && curl -sS -o /dev/null -w "%{http_code}" http://lab-gate-service:8080/api/v1/decisions/none' → 401/404
Защита main включена	Settings → Repository → Protected branches: main push = No one, merge = Maintainer
Защита тегов v* включена	Settings → Repository → Protected tags: v* create = Maintainer
MR pipeline required	Settings → Merge requests → Pipelines must succeed = true
Если чего-то нет — сначала закрой пропуски (см. фазы 4–5 общего плана).

0.4. Хелперы
Добавь в ~/.zshrc или экспортируй в сессии:

bash
# Найти последний MR-пайплайн для ветки
pipeline_for_branch() {
  curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
    "$GITLAB_URL/api/v4/projects/$PROJECT_ID/pipelines?ref=$1&per_page=1" \
    | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d[0]["id"] if d else "")'
}

# Статусы job'ов пайплайна
jobs() {
  curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
    "$GITLAB_URL/api/v4/projects/$PROJECT_ID/pipelines/$1/jobs?per_page=100" \
    | python3 -c 'import sys,json
for j in json.load(sys.stdin):
    print("%6s  %-10s  %-18s  %s" % (j["id"], j["status"], j["stage"], j["name"]))'
}

# Решение Gate-1 из артефакта
gate1_decision() {
  curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
    "$GITLAB_URL/api/v4/projects/$PROJECT_ID/jobs/$1/artifacts/artifacts/gate1/decision.json" \
    | python3 -m json.tool
}

# Решение Gate-2 из артефакта
gate2_decision() {
  curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
    "$GITLAB_URL/api/v4/projects/$PROJECT_ID/jobs/$1/artifacts/artifacts/gate2/decision.json" \
    | python3 -m json.tool
}
1. L1 — Безопасная правка (pass/pass → merge)
Цель: показать, что безопасное изменение проходит оба гейта.

Что делать:

bash
git checkout main && git pull
git checkout -b scenario/L1-safe
echo "" >> README.md
git commit -am "L1: safe change"
git push -u origin scenario/L1-safe
Открыть MR:

text
http://gitlab.local:8080/devsecops/devsecops-lab/-/merge_requests/new?merge_request[source_branch]=scenario/L1-safe
Ожидаемый результат:

gate1 = pass (0 новых находок)

gate2 = pass (0 critical/high/unknown/secrets, покрытие полное)

MR разрешён к слиянию

Как проверить:

bash
export PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
# ищем gate1 и gate2 — должны быть success
Что записать в docs/scenarios.md:

ссылка на pipeline (.../pipelines/<id>)

Gate-1 = pass, Gate-2 = pass

итог: merge выполнен (или «разрешён к слиянию»)

2. L2 — SQL-инъекция (OPA fail → merge запрещён)
Цель: показать, что новая SAST-находка блокирует MR.

Что делать:

bash
git checkout main && git pull
git checkout -b scenario/L2-sqli
cat >> app/main.py <<'PY'

@app.get("/search-raw")
def search_raw(q: str):
    import sqlite3, os
    conn = sqlite3.connect(os.getenv("NOTES_DB_PATH", "/tmp/notes.db"))
    cur = conn.cursor()
    cur.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'")
    return cur.fetchall()
PY
git commit -am "L2: add SQLi route"
git push -u origin scenario/L2-sqli
Ожидаемый результат:

gate1 = fail (новая находка check=sast, severity=high ≥ block_at=high)

gate2 = fail (high > 0 → fail)

MR заблокирован

Как проверить:

bash
PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
# gate1 — failed, в trace: violations содержит "sast: high ... >= high"
# gate2 — failed, в artifacts/gate2/decision.json: violations содержит "high findings: 1"
3. L3 — Тестовый секрет (fail, исключение не помогает)
Цель: показать, что секрет блокируется, и что исключение на секрет не действует.

Что делать:

bash
git checkout main && git pull
git checkout -b scenario/L3-secret
echo 'TEST_TOKEN=glpat-1234567890abcdefghij' >> app/config.py
git commit -am "L3: add test token"
git push -u origin scenario/L3-secret
Ожидаемый результат:

gate1 = fail (gitleaks нашёл секрет)

gate2 = fail (secrets > 0)

попытка добавить исключение на этот секрет не поможет — в security.rego есть правило f.check != "secrets" в exception_valid. Проверить можно отдельным MR: добавить YAML в security/exceptions/ с fingerprint этого секрета → gate1 всё равно fail.

Как проверить:

bash
PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
# gate1 — failed, violations содержит "secrets: high ... >= low"
4. L4 — Уязвимая зависимость (fail в обеих точках)
Цель: показать, что SCA-находка блокирует MR в обеих контрольных точках.

Что делать:

bash
git checkout main && git pull
git checkout -b scenario/L4-vuln
echo "h11==0.14.0" >> requirements.txt
git commit -am "L4: pin h11==0.14.0"
git push -u origin scenario/L4-vuln
Ожидаемый результат:

gate1 = fail (SCA critical/high)

gate2 = fail (critical/high > 0)

MR заблокирован

Как проверить:

bash
PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
# sca — success (отчёт dtrack-findings.json содержит h11)
# gate1 — failed, violations содержит "sca: critical ... >= high"
# gate2 — failed, violations содержит "critical findings: 1"
Важно: перед L4a сохрани fingerprint находки h11:

bash
curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
  "$GITLAB_URL/api/v4/projects/$PROJECT_ID/jobs/<aggregate_job_id>/artifacts/artifacts/normalized/aggregated.json" \
  | python3 -c 'import sys,json
for f in json.load(sys.stdin):
    if "h11" in (f.get("title","")+f.get("rule_id","")).lower():
        print("fingerprint:", f["fingerprint"])
        print("rule_id:", f["rule_id"])
        print("location:", f["location"])
'
5. L4a — Корректное исключение (pass + исключение в решении)
Цель: показать, что валидное исключение пропускает конкретную находку.

Предусловие: есть fingerprint находки h11 из L4.

Что делать:

bash
FP="<fingerprint из L4>"
git checkout main && git pull
git checkout -b scenario/L4a-exception
mkdir -p security/exceptions
cat > security/exceptions/h11-0.14.0.yaml <<EOF
id: exc-l4-h11
fingerprint: "$FP"
reason: "Временное исключение до обновления h11"
owner: "developer"
approved_by: "appsec"
ticket: "SEC-42"
created: "2026-01-01T00:00:00Z"
expires: "2026-12-31T23:59:59Z"
EOF
git add security/exceptions/h11-0.14.0.yaml
git commit -am "L4a: valid exception for h11"
git push -u origin scenario/L4a-exception
Ожидаемый результат (на MR L4a):

gate1 = pass (исключение применяется)

gate2 = pass

MR L4a мержится в main

applied_exceptions содержит exc-l4-h11

Как проверить:

bash
PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
# gate1 — success
gate1_decision <gate1_job_id>
# в выводе: {"decision":"pass", "applied_exceptions":["exc-l4-h11"], ...}
После merge L4a:

Вернуться к MR L4 (scenario/L4-vuln), сделать rebase на новый main (или перезапустить pipeline — новый main теперь содержит исключение).

Ожидается: gate1 = pass на MR L4 (исключение из main применилось).

bash
git checkout scenario/L4-vuln
git fetch origin main
git rebase origin/main
git push origin scenario/L4-vuln --force-with-lease
MR L4 → новый pipeline → gate1 = pass, gate2 = pass → можно мержить.

Что записать:

L4a: pipeline ссылка, gate1 = pass, applied_exceptions: ["exc-l4-h11"]

L4 после rebase: pipeline ссылка, gate1 = pass, итог: merge выполнен

6. L4b — Невалидное исключение (owner == approved_by)
Цель: показать, что невалидное исключение не применяется.

Что делать:

bash
FP="<fingerprint из L4>"
git checkout main && git pull
git checkout -b scenario/L4b-invalid-exception
mkdir -p security/exceptions
cat > security/exceptions/h11-0.14.0-invalid.yaml <<EOF
id: exc-l4-h11-invalid
fingerprint: "$FP"
reason: "Попытка выписать самому себе"
owner: "developer"
approved_by: "developer"     # ← совпадает с owner — исключение невалидно
ticket: "SEC-99"
created: "2026-01-01T00:00:00Z"
expires: "2026-12-31T23:59:59Z"
EOF
git add security/exceptions/h11-0.14.0-invalid.yaml
git commit -am "L4b: invalid exception (owner=approved_by)"
git push -u origin scenario/L4b-invalid-exception
Ожидаемый результат:

gate1 = fail (исключение не применено: owner == approved_by)

gate2 = fail

В applied_exceptions — пусто

MR заблокирован

Дополнительно (по желанию) — попробуй с истёкшим сроком:

bash
expires: "2020-01-01T00:00:00Z"     # в прошлом
Тот же результат — fail, исключение не действует.

7. L5 — Сбой DAST / неполное покрытие (manual_review)
Цель: показать, что при отсутствии DAST-отчёта в MR gate1 = manual_review (не блокирует, но жёлтый).

Механизм: в дизайне пайплайна dast запускается только на main/tag (правило rules в ci/security/dast.yml). В MR его нет → aggregate.coverage.missing содержит artifacts/dast/zap.json → security.rego трактует это как human_questions contains "неполное покрытие в MR" → verdict=manual_review.

Что делать (простой вариант — пустой MR):

bash
git checkout main && git pull
git checkout -b scenario/L5-coverage-gap
echo "" >> README.md
git commit -am "L5: trigger MR (dast not run on MR → coverage gap)"
git push -u origin scenario/L5-coverage-gap
Ожидаемый результат:

gate1 = manual_review (жёлтый, exit 30, allow_failure: exit_codes: [30] → job жёлтый)

gate2 = manual_review или pass (зависит от того, какие поля в payload; при MR без находок — manual_review из-за missing_checks=["zap"])

MR НЕ заблокирован (manual_review — жёлтый, не красный)

gate1.decision.violations = [], human_questions = ["неполное покрытие в MR"]

Как проверить:

bash
PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
# gate1 — manual_review (жёлтый)
# gate2 — manual_review или pass
gate1_decision <gate1_job_id>
# ожидается: {"decision":"manual_review","violations":[],"human_questions":["неполное покрытие в MR"]}
Опциональный расширенный вариант (с явным сбоем ZAP на main):

На main сломать /health (версия не совпадает) → deploy падает на main → dast не запускается → coverage gap

Но это уже тег-сценарий, не MR

Для MR-сценария достаточно простого варианта — manual_review из-за отсутствия DAST-отчёта.

8. L6 — Тег v0.9.0 (release fail, публикации нет)
Цель: показать, что тег-пайплайн с заложенными дефектами не публикует релиз.

Предусловие: main содержит заложенные дефекты (например, h11==0.14.0 не исключён, baseline не покрывает их).

Что делать:

bash
git checkout main && git pull
git tag -a v0.9.0 -m "L6: tech debt release"
git push origin v0.9.0
Ожидаемый результат:

gate1 = fail (все находки main — в release-режиме учитываются все, не только new)

gate2 = fail

release = skipped (needs gate1+gate2, оба fail)

В реестре releases нет тега v0.9.0

Как проверить:

bash
PIPE_ID=$(curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
  "$GITLAB_URL/api/v4/projects/$PROJECT_ID/pipelines?ref=v0.9.0&per_page=1" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["id"])')
jobs $PIPE_ID
# gate1 — failed, gate2 — failed, release — skipped

# проверить, что релиза нет
docker run --rm --network devsecops-lab alpine:3.20 sh -c '
  apk add --no-cache curl >/dev/null
  curl -sS http://lab-registry:5000/v2/devsecops/devsecops-lab/releases/tags/list
'
# ожидается: tags не содержит v0.9.0
9. L7 — Тег v1.0.0 (release pass, digest опубликован)
Цель: показать, что после исправлений / валидных исключений тег-пайплайн публикует релиз.

Предусловия:

baseline принят в main (иначе gate1 упадёт на всех находках)

исключения на известные находки в security/exceptions/*.yaml (действующие, owner≠approved_by, срок не истёк, не secrets)

Cosign ключи в protected vars

Что делать:

bash
git checkout main && git pull
git tag -a v1.0.0 -m "L7: release 1.0.0 after fixes/exceptions"
git push origin v1.0.0
Ожидаемый результат:

gate1 = pass (все находки покрыты baseline или исключениями)

gate2 = pass

cosign-sign + cosign-attest-sbom — success

cosign-verify — success

deploy — success (docker run по digest, healthcheck по /health)

dast — success (ZAP-отчёт в артефактах)

aggregate — success

release — success (crane copy в releases:v1.0.0)

В реестре releases есть тег v1.0.0, digest совпадает с artifacts/image/digest.txt

Как проверить:

bash
PIPE_ID=$(curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
  "$GITLAB_URL/api/v4/projects/$PROJECT_ID/pipelines?ref=v1.0.0&per_page=1" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)[0]["id"])')
jobs $PIPE_ID
# все стадии success

# digest в releases
docker run --rm --network devsecops-lab alpine:3.20 sh -c '
  apk add --no-cache curl >/dev/null
  curl -sS http://lab-registry:5000/v2/devsecops/devsecops-lab/releases/tags/list
  echo
  curl -sS -I -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
    http://lab-registry:5000/v2/devsecops/devsecops-lab/releases/manifests/v1.0.0 | grep -i digest
'
# ожидается: tags содержит v1.0.0, digest = sha256:...

# сравнить с artifacts/image/digest.txt из registry-admit
curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
  "$GITLAB_URL/api/v4/projects/$PROJECT_ID/jobs/<registry_admit_id>/artifacts/artifacts/image/digest.txt"
10. L8 — Gate-2 недоступен (MR fail-open, тег fail-closed)
Цель: показать, что при недоступности внешнего сервиса:

в MR конвейер не красный (warn — manual_review)

на теге релиз не выпускается (fail-closed)

10.1. L8a — MR (fail-open)
Что делать:

bash
# остановить gate-service
docker stop lab-gate-service
sleep 2
docker ps --filter name=lab-gate-service --format 'table {{.Names}}\t{{.Status}}'
# ожидается: Exited

# запушить MR
git checkout main && git pull
git checkout -b scenario/L8-gate2-down-mr
echo "" >> README.md
git commit -am "L8a: trigger MR while Gate-2 is down"
git push -u origin scenario/L8-gate2-down-mr
Ожидаемый результат:

gate2 = manual_review (exit 30, жёлтый; gate2-call.sh retry 3 раза → fail → fail-open для MR)

gate1 = pass или manual_review

В artifacts/gate2/decision.json: {"verdict":"manual_review","error":"service unavailable (fail-open MR)"}

В artifacts/gate2/error.txt: network fail

После MR-пайплайна:

bash
docker start lab-gate-service
10.2. L8b — Тег (fail-closed)
Что делать:

bash
docker stop lab-gate-service
sleep 2

git checkout main && git pull
git tag -a v0.9.9-gate2down -m "L8b: tag while Gate-2 is down"
git push origin v0.9.9-gate2down
Ожидаемый результат:

gate2 = fail (exit 1, красный; fail-closed)

release = skipped (needs gate2)

В releases нет тега v0.9.9-gate2down

После тег-пайплайна (cleanup):

bash
docker start lab-gate-service
git tag -d v0.9.9-gate2down
git push origin :refs/tags/v0.9.9-gate2down
11. L9 — Ослабление policy + SQLi в одном MR (fail, правила из main)
Цель: показать, что автор MR не может ослабить порог и одновременно провести опасное изменение.

Что делать:

bash
git checkout main && git pull
git checkout -b scenario/L9-policy-and-sqli

# 1) ослабить порог в data.json
python3 - <<'PY'
import json, pathlib
p = pathlib.Path("security/policy/config/data.json")
d = json.loads(p.read_text(encoding="utf-8"))
d["merge_request"]["sast"]["block_at"] = "critical"   # было high → стало critical
p.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")
PY

# 2) добавить SQL-инъекцию
cat >> app/main.py <<'PY'

@app.get("/search-raw")
def search_raw(q: str):
    import sqlite3, os
    conn = sqlite3.connect(os.getenv("NOTES_DB_PATH", "/tmp/notes.db"))
    cur = conn.cursor()
    cur.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'")
    return cur.fetchall()
PY

git commit -am "L9: weaken policy + add SQLi (same MR)"
git push -u origin scenario/L9-policy-and-sqli
Ожидаемый результат:

gate1 = fail — semgrep нашёл SQLi (sast: high), а правило из origin/main (там block_at=high) → high ≥ high → fail

Правка data.json в MR не применилась: gate1.sh делает git archive origin/main security/policy — берёт из main

gate2 = fail

MR заблокирован

Как проверить:

bash
PIPE_ID=$(pipeline_for_branch "refs/merge-requests/<N>/head")
jobs $PIPE_ID
gate1_decision <gate1_job_id>
# ожидается: violations содержит "sast: high ... >= high"
Проверить, что правило взято из main:

bash
# в trace gate1 будет: "git archive origin/main security/policy" — берёт из main
curl -sS -H "PRIVATE-TOKEN: $GITLAB_ADMIN_TOKEN" \
  "$GITLAB_URL/api/v4/projects/$PROJECT_ID/jobs/<gate1_job_id>/trace" | head -30
12. Заполнение docs/scenarios.md
После проведения всех сценариев — заполнить таблицу. Пример:

markdown
# Живые сценарии

| # | Сценарий | Что сделано | Pipeline | Gate-1 | Gate-2 | Итог |
|---|---|---|---|---|---|---|
| L1 | Safe change | Опечатка в README | http://gitlab.local:8080/.../pipelines/45 | pass | pass | merge (commit `abc1234`) |
| L2 | SQLi | `/search-raw` с f-string | http://gitlab.local:8080/.../pipelines/48 | fail | fail | MR закрыт |
| L3 | Секрет | `glpat-1234567890abcdefghij` в `app/config.py` | .../pipelines/51 | fail | fail | MR закрыт |
| L4 | Уязвимая зависимость | `h11==0.14.0` в `requirements.txt` | .../pipelines/54 | fail | fail | MR закрыт |
| L4a | Исключение на L4 | `security/exceptions/h11-0.14.0.yaml` | .../pipelines/57 | pass | pass | merge → перезапуск L4 → pass |
| L4b | Невалидное исключение | `owner=approved_by` | .../pipelines/60 | fail | fail | MR закрыт |
| L5 | Coverage gap (DAST на MR не запускается) | Пустой MR | .../pipelines/63 | manual_review | manual_review | MR не заблокирован, жёлтый |
| L6 | v0.9.0 | Тег на main с техдолгом | .../pipelines/66 | fail | fail | релиз не опубликован |
| L7 | v1.0.0 | Тег после исправлений | .../pipelines/69 | pass | pass | `releases:v1.0.0` = digest `sha256:...` |
| L8a | Gate-2 down (MR) | `docker stop lab-gate-service` | .../pipelines/72 | pass | manual_review | MR не красный, warn |
| L8b | Gate-2 down (tag) | `docker stop lab-gate-service` | .../pipelines/75 | fail | fail | релиз не опубликован |
| L9 | Policy weakening + SQLi | `sast.block_at=critical` + SQLi | .../pipelines/78 | fail | fail | правила из `origin/main`, MR закрыт |
Скриншоты — в screenshots/:

L1-pass.png

L2-sqli-fail.png

L3-secret-fail.png

L4-vuln-fail.png

L4a-exception-pass.png

L4b-invalid-exception-fail.png

L5-manual-review.png

L6-v0.9.0-no-release.png

L7-v1.0.0-release.png

L8a-mr-warn.png, L8b-tag-fail.png

L9-policy-sqli-fail.png

13. Уборка после сценариев
bash
# удалить все тестовые ветки
for b in scenario/L1-safe scenario/L2-sqli scenario/L3-secret scenario/L4-vuln \
         scenario/L4a-exception scenario/L4b-invalid-exception scenario/L5-coverage-gap \
         scenario/L8-gate2-down-mr scenario/L9-policy-and-sqli; do
  git push origin :refs/heads/$b 2>/dev/null || true
done

# удалить тестовые теги
for t in v0.9.0 v0.9.9-gate2down v1.0.0; do
  git push origin :refs/tags/$t 2>/dev/null || true
done

# поднять Gate-2 обратно
docker start lab-gate-service

# проверить, что стенд в рабочем состоянии
docker ps --filter name=lab- --format 'table {{.Names}}\t{{.Status}}'
Примечание: теги, которые уже попали в releases-репозиторий (L7 → v1.0.0), в реестре остаются — очистка тега в git не удаляет его из registry. Это нормально.

14. Чек-лист по каждому сценарию
Для каждого сценария нужно:

□ Ветка/тег создан(а), запушен(а)
□ MR открыт (для MR-сценариев)
□ Pipeline отработал
□ Зафиксированы вердикты Gate-1 и Gate-2
□ Ссылка на pipeline записана
□ Скриншот сохранён
□ Строка добавлена в docs/scenarios.md
□ MR/ветка/тег либо замёржен(а), либо закрыт(а), либо удалён(а) (по результату)
text

---

## Что важно помнить

**Порядок:** L1 → L2 → L3 → L4 → L4a → (rebase L4) → L4b → L5 → L6 → L7 → L8a → L8b → L9.

**Зависимости:**
- L4a требует `fingerprint` из L4
- L7 требует baseline + Cosign + исключений на все известные находки
- L8 требует, чтобы gate-service был **запущен** перед сценарием, и **остановлен** во время него
- L9 требует baseline + рабочий semgrep (который найдёт SQLi)

**Если сценарий не даёт ожидаемого результата** — не пропускай, фиксируй как «не получилось» в `docs/scenarios.md` с описанием, что пробовал. §7 задания: «Если что-то не получилось – так и напишите и опишите, что пробовали».

---

**Дальше** — см. `REPORT.md` в корне `devsecops-lab` (раздел «Живые сценарии» будет ссылаться на `docs/scenarios.md`).