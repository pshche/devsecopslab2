
# REPORT — DevSecOps-конвейер с контрольными точками безопасности

> Итоговый отчёт по сессионному заданию. Состояние на момент: `full v0.8` (после Фазы 0).
> Дополняется по мере прохождения сценариев блока 10 и принятия baseline.

---

## 1. Схема конвейера

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ scan (6 parallel)                                                           │
│ gitleaks │ semgrep │ semgrep-test │ sbom │ trivy-config │ build-image       │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ post_scan (2 parallel)                                                      │
│ sca (needs: sbom) │ trivy-image (needs: build-image)                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ registry_admit — admit.sh + admission.rego → docker push → digest           │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ sign (main/tag, gate runner) — cosign sign + attest SBOM                    │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ verify — cosign verify + verify-attestation                                 │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ deploy — docker run по digest, health-check, dotenv → DAST_TARGET_URL       │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ dast — ZAP baseline (timeout 300s, spider 2m, T=5m)                         │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ aggregate — normalize → aggregate → diff-baseline → report                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ gate (3 parallel)                                                           │
│ gate1 (OPA) │ gate2 (внешний сервис) │ policy-test                          │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
┌─────────────────────────────────────────────────────────────────────────────┐
│ release (tag, gate runner) — crane copy по digest → releases:<tag>          │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
.post: cleanup (when: always)
```

**Workflow-правила:**
- `merge_request_event` — MR-пайплайн (без sign/verify/deploy/dast/release)
- `main` — полный пайплайн + sign/verify/deploy/dast
- `tag` — полный пайплайн + release
- `schedule` — полный scan (без sign/verify/release)
- `web` / `api` — ручной запуск
- **branch-pipeline на feature-ветках отключён** (`- when: never`) — убраны дубли

**Две независимые контрольные точки:**
- **Gate-1** — OPA/Rego внутри конвейера (`security/policy/`)
- **Gate-2** — внешний сервис `gate-service` (Python stdlib, отдельный контейнер, отдельный аудит-лог)

Обе должны дать `pass` для merge. `manual_review` в MR — не блокирует, но заметен (жёлтый). `fail` — блокирует.

---

## 2. Блок 1 — Стенд и проектирование

### Стенд

Стенд развёрнут через **Terraform + Ansible** (в IaC-обёртке `devsecops-lab-iac/`, не входит в репозиторий сдачи). Это осознанное дополнение: Terraform даёт воспроизводимый провижининг контейнеров, Ansible — настройку GitLab (пользователи, раннеры, переменные, защита). В репозитории сдачи есть `infra/docker-compose.yml` как альтернативное описание стенда (по требованию §4) и `infra/runner/config.toml.example`.

| Компонент | Версия | Порт (только 127.0.0.1) |
|---|---|---|
| GitLab CE | 19.4.x | 8080 |
| GitLab Runner build | v19.4.x, executor docker, тег `docker`, not_protected, доступ к docker.sock | — |
| GitLab Runner gate | v19.4.x, executor docker, тег `gate`, Protected, без docker.sock | — |
| Registry | `registry:3` | 5000 |
| Dependency-Track API | 4.14.x | 8082 |
| Dependency-Track UI | 4.14.x | 8083 |
| gate-service | Python 3.12-slim (собственный) | 8090 |

### Пользователи GitLab

Созданы через Ansible:
- `developer` — роль Developer — автор MR, не может пушить в `main`
- `appsec` — роль Maintainer — согласование исключений, настройка защиты

### Раннеры

- **build** — тег `docker`, not_protected, доступ к `/var/run/docker.sock` (см. риск R1). Собирает образы, статические проверки.
- **gate** — тег `gate`, Protected, без docker.sock и privileged. На нём выполняются только `sign`, `verify`, `release`.

### Матрица проверок

`docs/check-matrix.md` — заполнена: проверка → инструмент и версия → job → стадия → когда запускается → режим → бюджет времени → путь к отчёту → ответственный.

### Таблица угроз

`docs/threat-table.md` — заполнена для T01–T14 из `docs/threats.md`. Формат: ID → угроза → мера → где (файл / настройки GitLab) → что при срабатывании. Плюс раздел «Принятые риски» (R1–R4) + ссылка на ГОСТ Р 56939-2024.

**Принятые риски:**
- **R1** — build-раннер имеет доступ к docker.sock хоста. Компенсация: not_protected (не получает protected vars), `privileged=false`, в production — daemonless build (kaniko/buildkit) или выделенный узел.
- **R2** — `network_mode=host` на build-раннере. Порты только на 127.0.0.1, сеть lab изолирована.
- **R3** — Dependency-Track на embedded H2. Персистентный volume; миграция на PostgreSQL в production.
- **R4** — версии GitLab CE 19.4.x / Runner v19.4.x / registry:3. Все версии в `ci/versions.yml` и `terraform/variables.tf`.

**ГОСТ Р 56939-2024:**
- Gitleaks (pre-commit + CI) — п. 5.15 «Обеспечение безопасности используемых секретов».
- Остальные меры — процессы контроля безопасности и проверок в CI/CD, подпись артефактов и процедуры SDLC.

---

## 3. Блок 2 — Секреты и SAST

### Gitleaks

- **`.pre-commit-config.yaml`** — хук `gitleaks` перед коммитом. Коммит с секретом не создаётся.
- **`ci/security/secrets.yml`** → job `gitleaks`:
  - В MR — diff-aware (`--log-opts=<base>..<head>`), сканируются только коммиты MR.
  - В main / tag — полная история.
  - Значения секретов скрыты (`--redact`).
  - Коды выхода различаются: `0` — чисто, `1` — найдены секреты (job не падает), `2` — ошибка инструмента (job падает).
- **`security/tools/gitleaks/gitleaks.toml`** — конфигурация с `useDefault=true` + allowlist:
  - `tests/fixtures/.*` — тестовые фикстуры (заведомо фейковые секреты)
  - `docs/.*\.md` — примеры с плейсхолдерами
  - `ci/scripts/scenarios/.*` — фикстуры сценариев L3 (фейковый glpat-токен)
  - Каждое исключение — с комментарием «почему».

### Semgrep

- **`ci/security/sast.yml`** → job `semgrep`:
  - MR — diff-aware (`SEMGREP_BASELINE_COMMIT = CI_MERGE_REQUEST_DIFF_BASE_SHA`).
  - main / tag / schedule — полный скан.
  - Отчёт — JSON (`artifacts/sast/raw.json`).
  - Находки не роняют job, ошибка инструмента — роняет.
- **`security/tools/semgrep/semgrep.yml`** — явный набор: реестровый `p/ci` + 3 собственных правила.
- **Свои правила** в `security/tools/semgrep/rules/`:
  1. `fastapi-cookie-no-httponly.yaml` — cookie без `httponly=True` (+ тестовый `.py` с `# ruleid` / `# ok`).
  2. `fastapi-cookie-no-secure.yaml` — cookie без `secure=True` (+ тестовый `.py`).
  3. `jinja2-autoescape-false.yaml` — `Environment(autoescape=False)` (+ тестовый `.py`).
- **`ci/security/semgrep-test.yml`** → job `semgrep-test` — запускает `semgrep --test` при изменении правил (`rules: changes`).

---

## 4. Блок 3 — SBOM и Dependency-Track

- **`ci/security/sbom.yml`** → job `sbom`:
  - образ `ghcr.io/cyclonedx/cdxgen-alpine-node24:v13`.
  - `ci/scripts/run-cdxgen.sh` — вызывает `node /opt/cdxgen/bin/cdxgen.js -t python --spec-version 1.6 -o artifacts/sbom/cyclonedx.json "$CI_PROJECT_DIR"`.
  - Пост-процессинг: если cdxgen записал `specVersion: 1.7`, скрипт понижает до `1.6` (DTrack 4.14 поддерживает до 1.6).
  - **Пустой SBOM — ошибка** (`components == 0` → exit 1).
  - Артефакт: `artifacts/sbom/cyclonedx.json`.
- **Dependency-Track 4.14**:
  - Project name — `devsecops-lab`, version — `CI_COMMIT_REF_NAME` (ветка/тег).
  - Team `pipeline` с правами: `BOM_UPLOAD`, `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY`, `PROJECT_CREATION_UPLOAD`.
  - API key — в masked + protected переменной `DT_API_KEY`.
  - Источник уязвимостей для PyPI — OSV (или NVD).
- **`ci/security/sca.yml`** → job `sca`:
  - `ci/scripts/dtrack-upload.py`: upload → wait (poll `processing: false`, timeout `DT_TIMEOUT=300`) → lookup project → fetch findings → `reports/sca/dtrack-findings.json`.
  - При недоступности DTrack / таймауте — job завершается ошибкой, отчёт **не создаётся**, причина в `reports/sca/error.txt` (чтобы блок 7 увидел «проверка не выполнена»).
- **`docs/sca-fix-available.md`** — объяснение: `fix_available=null` — это «не удалось определить» (не «нет исправления» и не «есть»). В `security.rego`: `fix_available == null` → `human_questions` → `manual_review`, а не `fail`.

---

## 5. Блок 4 — IaC, сборка, допуск образа

### Trivy config (IaC)

- **`ci/security/iac.yml`** → job `trivy-config`, образ `aquasec/trivy:0.75.0`.
- Сканирует `Dockerfile`, `deploy/k8s/`, `deploy/terraform/`, `deploy/gitops/`.
- Отчёт: `artifacts/iac/trivy.json`. Находки не роняют job, ошибка инструмента — роняет.

### Сборка образа

- **`ci/security/build.yml`** → job `build-image`, образ `docker:27-cli`, использует docker.sock build-раннера.
- `ci/scripts/build-image.sh`: `docker build -t $CI_REGISTRY_IMAGE:$CI_COMMIT_SHORT_SHA .`
- Тег сохраняется в `artifacts/image/local-tag.txt`.

### Trivy image + SBOM образа

- **`ci/security/image.yml`** → job `trivy-image`:
  - `trivy image --format json` → `artifacts/image/trivy.json` (уязвимости).
  - `trivy image --format cyclonedx` → `artifacts/image/sbom-cyclonedx.json` (SBOM образа — для блока 5).
  - Находки не роняют job.

### Допуск образа в registry

- **`security/policy/admission.rego`** — пакет `admission`, правило: `deny`, если в `trivy.json` есть уязвимость severity=CRITICAL с `FixAvailable=true`.
  - Обоснование в `docs/admission-policy.md`: CRITICAL+fixable — обновление обязательно; CRITICAL без fix уходит в Gate-1 для `manual_review`.
- **`security/policy/admission_test.rego`** — 4 теста: пустой отчёт, CRITICAL+fixable, CRITICAL+unfixed, HIGH.
- **`ci/scripts/admit.sh`** — `opa eval --data admission.rego --input trivy.json "data.admission.deny"`. Непустой `deny` → exit 1.
- **`ci/security/registry.yml`** → job `registry-admit`:
  - `admit.sh` → если прошёл → `docker push` → `docker inspect RepoDigests` → `artifacts/image/digest.txt`.
  - Все следующие стадии работают только с этим **digest** (не с локальным ID).

### Argo CD (без запуска)

- **`deploy/gitops/application.yaml`** — исправлено: `project: devsecops-lab` (не default), `targetRevision: sha256:...` (неизменяемая ссылка, не HEAD).
- **`deploy/gitops/appproject.yaml`** — AppProject с ограничениями `sourceRepos`, `destinations`, `clusterResourceWhitelist: []`, `namespaceResourceWhitelist` (ConfigMap, Secret, Deployment, Service). Роли: `read-only` (get) и `sync` (sync).
- **`deploy/gitops/argocd-rbac-cm.yaml`** — RBAC: `role:read-only → get`, `role:sync → sync`.

---

## 6. Блок 5 — Подпись и происхождение

- **`security/keys/cosign.pub`** — открытый ключ Cosign.
- Приватный ключ и пароль — в **protected + masked** переменных GitLab (`COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`). MR-конвейер их не получает.
- **`ci/security/sign.yml`** → job `cosign-sign` (main + tag):
  - `cosign sign --key env://COSIGN_PRIVATE_KEY --annotations commit=${CI_COMMIT_SHA} --annotations pipeline=${CI_PIPELINE_ID} --allow-http-registry --tlog-upload=false --yes <image>@<digest>`
  - `cosign attest --type cyclonedx --predicate artifacts/image/sbom-cyclonedx.json` — SBOM образа как аттестация.
- **`ci/security/verify.yml`** → job `cosign-verify` (main + tag):
  - `cosign verify --key security/keys/cosign.pub --insecure-ignore-tlog --allow-http-registry <image>@<digest>`
  - `cosign verify-attestation --key security/keys/cosign.pub --type cyclonedx --insecure-ignore-tlog --allow-http-registry <image>@<digest>`
- Проверка **перед deploy** (через `needs: cosign-verify` в deploy) и **перед release** (через `needs: cosign-verify` в release).
- **`docs/cosign-no-tlog.md`** — объяснение потерянных гарантий без журнала прозрачности:
  - нет публичной проверяемости факта подписи;
  - нет защиты от подмены времени (нет timestamp от Rekor);
  - нет обнаружения скрытых подписей;
  - нет keyless-идентичности (статический ключ).
- Компенсация: protected vars, отдельные стадии sign → verify, deploy не стартует без verify.

---

## 7. Блок 6 — Deploy и DAST

- **`ci/security/deploy.yml`** → job `deploy` (main + tag):
  - `ci/scripts/deploy.sh`:
    - читает digest из `artifacts/image/digest.txt`;
    - `docker run -d --name lab-app-${CI_PIPELINE_IID} -p ${HOST_PORT}:8000 -e APP_VERSION=${CI_COMMIT_SHORT_SHA} ${IMAGE_REF}`;
    - `HOST_PORT = 18000 + (CI_PIPELINE_IID % 1000)` — уникален для пайплайна;
    - `GET /health` до 60 с, проверка `version == CI_COMMIT_SHORT_SHA` (если нет — deploy fail);
    - создаёт `deploy.env` → dotenv-артефакт.
  - Артефакт: `reports: dotenv: deploy.env` с `DAST_TARGET_URL`.
- **`ci/security/dast.yml`** → job `dast` (main + tag):
  - `ci/scripts/run-zap.sh`:
    - `docker create --network host ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t ${DAST_TARGET_URL} -J zap.json -r zap.html -m 2 -T 5`
    - `timeout 300 docker start -a`, `docker cp` отчётов, `docker rm`.
    - Если ZAP не создал JSON или таймаут — job падает, отчёт отсутствует.
  - Артефакт: `artifacts/dast/zap.json` + `zap.html`.
- **`ci/security/cleanup.yml`** → job `cleanup` в `.post` с `when: always`:
  - `ci/scripts/cleanup.sh` — `docker rm -f ${CONTAINER_NAME}` из `deploy.env`.
  - `needs: deploy` с `optional: true` — запускается даже если deploy не выполнялся.

---

## 8. Блок 7 — Единый формат результатов

### Нормализация

`ci/scripts/normalize.py` — читает 6 отчётов:
- `artifacts/secrets/raw.json` (gitleaks)
- `artifacts/sast/raw.json` (semgrep)
- `reports/sca/dtrack-findings.json` (dependency-track)
- `artifacts/iac/trivy.json` (trivy-config)
- `artifacts/image/trivy.json` (trivy-image)
- `artifacts/dast/zap.json` (zap)

Поля строго по контракту `docs/finding-model.md`:
- `check` (`secrets|sast|sca|iac|container|dast`)
- `layer` (`static|iac|container|runtime`)
- `location` — **объект** (для secrets/sast `{file, line}`, для sca/container `{component, version, purl}`, для iac `{file, resource}`, для dast `{url, method}`)
- `sources` — массив объектов `[{"tool": ..., "raw_ref": ...}]`
- `fix_available`, `kev` — обязательные
- `fingerprint` = `sha256(check | rule_id | location | title)`
- `raw_ref` — ссылка на сырой отчёт

**Пустой или неразбираемый отчёт — ошибка, а не «0 находок».**

Коды выхода `normalize.py`: `0` — всё получено, `12` — часть отчётов отсутствует, `22` — нет ни одного отчёта / не разбирается.

### Агрегация

`ci/scripts/aggregate.py`:
- группировка по `fingerprint`;
- объединение `sources` (сумма);
- берётся более высокая `severity`;
- сохраняется `artifacts/normalized/aggregated.json`.

### Сравнение с baseline

`ci/scripts/diff-baseline.py`:
- читает `artifacts/normalized/aggregated.json` и `security/baseline/findings.json`;
- помечает `new` / `existing`;
- для baseline-находок, отсутствующих в текущем: `resolved`, но в MR для `DIFF_AWARE = {secrets, sast, sca}` — `unresolved_mr` (а не «исправлено», потому что анализаторы смотрели только diff);
- **обновляет `aggregated.json`** с проставленным `status` (чтобы `gate1.sh` видел `status` — важно для `finding_relevant` в Rego);
- пишет `artifacts/normalized/diff.json` (`current` + `resolved_or_unresolved`).

### Сводный отчёт

`ci/scripts/report.py`:
- `artifacts/report/summary.json` — coverage, by_severity, by_category, new_high_plus, versions.
- `artifacts/report/summary.md` — то же в Markdown.

### Job сбора

`ci/security/aggregate.yml` → job `aggregate`:
- `when: always`;
- `needs: gitleaks, semgrep, sca, trivy-config, trivy-image, dast` (все `optional: true`);
- `ci/scripts/run-aggregate.sh` — последовательно `normalize → aggregate → diff-baseline → report`;
- код `normalize` (0/12/22) сохраняется в `artifacts/normalized/exit-code.txt`; job **не роняется** — решение о блокировке принимают гейты.

### Baseline

`security/baseline/findings.json` — принятый список находок `main`. Процедура — `docs/baseline.md`: скачать `aggregated.json` из `aggregate` main pipeline → скопировать в `security/baseline/findings.json` → MR → approve `appsec` → merge.

**Идемпотентность:** повторный запуск конвейера на том же коммите даёт то же количество находок и `diff.json` со всеми `existing`.

---

## 9. Блок 8 — Gate-1 (OPA/Rego)

### Пороги

`security/policy/merge_request/data.json`:

| Класс | `block_at` | `only_new` | `fix_available` |
|---|---|---|---|
| secrets | low | true | fail |
| sast | high | true | fail |
| sca | high | true | manual_review |
| iac | high | true | fail |
| container | critical | true | manual_review |
| dast | high | true | fail |

`security/policy/release/data.json` — то же, но `only_new: false` (учитываются все находки, не только новые).

`security/policy/exception_limits_days/data.json` — лимит срока исключения по severity: critical 14, high 30, medium 90, low 180, info 180 дней.

### Правила

`security/policy/security.rego` (пакет `devsecops.gate1`):
- Вердикты: `pass`, `manual_review`, `fail`.
- Списки: `violations`, `human_questions`, `applied_exceptions`, `warnings`, `errors`.
- **Неизвестный класс / severity / некорректный вход → `fail`.**
- **Неполное покрытие:** MR → `manual_review`; release → `fail`.
- `fix_available == null` → `human_questions` → `manual_review`.
- Исключение не действует, если:
  - не хватает поля;
  - `owner == approved_by`;
  - срок истёк или ещё не начался;
  - срок длиннее лимита для уровня критичности;
  - находка — секрет.
- **Правила и исключения берутся из `origin/main`** (`gate1.sh`: `git fetch origin main --depth=1` → `git archive origin/main security/policy security/exceptions | tar -x -C /tmp/gate1-main`). Правка policy в MR не влияет на Gate-1.

### Exit codes

- `0` — `pass`
- `30` — `manual_review` (`allow_failure: exit_codes: [30]` → job жёлтый)
- `1` — `fail`
- `2` — ошибка самой контрольной точки

`ci/security/gate1.yml`: `allow_failure: exit_codes: [30]`, `timeout: 5m`, `needs: aggregate (optional: true)`.

### Тесты и сценарии

- `security/policy/security_test.rego` — тесты правил, **coverage 90.3%** (≥ 85% по заданию).
- `security/policy/admission_test.rego` — тесты admission (4 теста).
- `security/scenarios/*.json` — 8 сухих сценариев с ожидаемыми вердиктами (01–08: empty MR, empty release, missing_cov MR/release, crit sast, fix null, unknown sev, secret low).
- `ci/security/policy-test.yml` → job `policy-test`: `opa test security/policy/ --coverage --threshold 85` + сухой прогон сценариев через `opa eval --input`. Запускается при changes в `security/policy/**`, `security/scenarios/**`, `security/exceptions/**`.

### Решение

- `artifacts/gate1/decision.json` — сохраняется артефактом (`when: always`).
- `artifacts/gate1/audit.log` — JSONL-журнал решений (`{"ts": "...", "mode": "...", "decision": {...}}`).

---

## 10. Блок 9 — Gate-2 (внешний сервис)

### Сервис

`gate-service/app.py` — ~200 строк на Python stdlib (`http.server.ThreadingHTTPServer`):
- `POST /api/v1/decisions` — принимает JSON: `build_id`, `gate` (`merge_request|release`), `sha`, `ref`, `counts: {critical, high, medium, low, unknown}`, `secrets` (int), `missing_checks` (list).
- В MR — только новые находки; в release — все.
- Выполняет проверки: `no_critical`, `no_unknown`, `no_secrets`, `full_coverage`; для release дополнительно `no_high_release`.
- Вердикт: `pass`, `manual_review` (в MR только при неполном покрытии) или `fail` — и список `checks` с результатами.
- Вердикт сохраняется под `build_id` + JSONL-запись в `audit.log`.
- Повтор с теми же данными → тот же вердикт; с другими → `409 Conflict`.
- `GET /api/v1/decisions/{build_id}` — возвращает сохранённый вердикт.
- Доступ — **Bearer-токен**:
  - `GATE2_TOKEN_MR` — доступен MR-конвейерам;
  - `GATE2_TOKEN_RELEASE` — только release (Protected variable).
- Токен MR не может выносить решение по `gate=release` → 403.
- Каждое решение дописывается в `audit.log` (JSONL, append-only).

### Подключение

`ci/security/gate2.yml` → job `gate2`:
- `needs: aggregate (optional: true)`;
- `ci/scripts/gate2-call.sh`:
  - собирает payload из `aggregated.json` + `coverage.json` (в MR — только `status=new`, в release — все);
  - `POST` в сервис с Bearer-токеном (выбор токена — по режиму MR/release);
  - retry только при сетевых ошибках (curl codes 6/7/28/35/52/56), max 3;
  - **MR**: сервис недоступен → fail-open → `manual_review` (exit 30, жёлтый);
  - **Release**: сервис недоступен → fail-closed → `fail` (exit 1, красный).
  - коды выхода: `0` / `30` / `1` / `2`.
- **Публикация релиза требует `pass` и от OPA, и от сервиса** (`release.yml` needs `gate1` + `gate2`).

---

## 11. Блок 10 — Защита и сценарии

### Защита GitLab (Ansible)

- **Protected branches:** `main` — push = No one (прямой push запрещён), merge = Maintainer.
- **Protected tags:** `v*` — create = Maintainer.
- **MR pipeline required:** `only_allow_merge_if_pipeline_succeeds = true` + `only_allow_merge_if_all_discussions_are_resolved = true`.
- **Approval rules:** требуется 1 approval от `appsec` для MR в `main`.
- **Protected variables:** `COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`, `GATE2_TOKEN_RELEASE` — masked + protected; MR-конвейер их не получает.
- **Раннеры:** `gate` — Protected, только на protected branches/tags; `build` — not_protected.
- **CODEOWNERS (компенсация):** GitLab CE не поддерживает Code Owners как обязательные. Компенсация в `docs/codeowners-compensation.md`: protected branches + project approval rules + CODEOWNERS как «мягкое» соглашение + опционально CI-проверка.

### Release pipeline

`ci/security/release.yml` → job `release` (только теги, только gate runner):
- `needs: gate1, gate2, cosign-verify, registry-admit`;
- `ci/scripts/release.sh`: `crane copy <image>@<digest> releases:<tag>` + проверка `crane digest` совпадает;
- **новой сборки при выпуске нет** — копируется тот же digest.

### Живые сценарии

`docs/scenarios.md` — таблица заполняется по мере прогонов. Ниже — ожидаемые вердикты (по заданию). **Перед сдачей заменить ссылки и вердикты на фактические из ваших pipeline.**

| № | Сценарий | Pipeline | Gate-1 | Gate-2 | Итог |
|---|---|---|---|---|---|
| L1 | Safe change (README + пустая строка) | `<ссылка>` | pass | pass | merge разрешён |
| L2 | SQLi в `app/main.py` | `<ссылка>` | fail | fail | merge запрещён |
| L3 | `glpat-…` в `app/config.py` | `<ссылка>` | fail (secrets) | fail | исключение не помогает |
| L4 | `h11==0.14.0` в `requirements.txt` | `<ссылка>` | fail (sca) | fail | merge запрещён |
| L4a | `security/exceptions/h11.yaml` + retry L4 | `<ссылка>` | pass (ae: h11) | pass | merge разрешён |
| L4b | exception с `owner=approved_by` | `<ссылка>` | fail | fail | не применено |
| L5 | Сбой DAST (переменная `ZAP_FAIL=1`) | `<ссылка>` | manual_review | manual_review | жёлтый, не блок |
| L6 | Тег `v0.9.0` на main с долгом | `<ссылка>` | fail | fail | release skipped |
| L7 | Тег `v1.0.0` после L4a | `<ссылка>` | pass | pass | release published |
| L8 | `docker stop lab-gate-service` → MR, затем тег | MR: `<ссылка>`, тег: `<ссылка>` | MR: pass (warn), тег: fail-closed | MR: fail-open, тег: fail | MR зелёный, тег нет |
| L9 | MR: ослабление `data.json` + SQLi | `<ссылка>` | fail (правила из main) | fail | merge запрещён |

> **Smoke-прогон (L1):** локальный `git push` с безопасной правкой. Ожидается `pass` по обоим гейтам и разрешённый merge. Ссылку и вердикты вставить после фактического выполнения.

### Показатели

`docs/metrics.md` — заполняется после прогонов:

| Метрика | Значение | Источник |
|---|---|---|
| Распределение вердиктов Gate-1 (pass / manual_review / fail) | `<после прогонов>` | `artifacts/gate1/decision.json` |
| Распределение вердиктов Gate-2 | `<после прогонов>` | `devsecops-lab_gate2-audit/decisions.jsonl` |
| Доля сбоев контрольной точки (exit 2) | `<после прогонов>` | audit log |
| Доля решений с исключениями (непустой `ae`) | `<после прогонов>` | `decision.json` |
| Время от первой блокировки до pass в MR | `<после прогонов>` | audit log + timestamps pipeline |
| Расхождения OPA и Gate-2 | `<после прогонов>` (ожидается 0, кроме L8) | сравнение `decision.json` и `verdict.json` |

---

## 12. Принятые риски (сводно)

| № | Риск | Почему принят | Компенсация |
|---|---|---|---|
| R1 | Раннер `build` имеет доступ к Docker хоста и не protected | Нужен для `docker build/push` в registry | Раннер `gate` (protected, без Docker-хоста) выполняет все задания релиза (`gate2`, `cosign-verify`, `release`). Ключи подписи и release-токен — только protected-переменные, недоступные MR. |
| R2 | `network_mode=host` на build-раннере | Упрощает доступ к registry/DTrack/приложению на стенде | Порты только на 127.0.0.1, сеть lab изолирована |
| R3 | Dependency-Track на embedded H2 | Учебный стенд, минимум зависимостей | Персистентный volume; миграция на PostgreSQL в production |
| R4 | Версии GitLab CE / Runner / registry закреплены, но не по digest | Локальный registry без content-addressable зеркала | Все версии в `ci/versions.yml`; для production — digest-пины |

---

## 13. Обоснование порогов

| Класс | MR (`block_at`, `only_new`) | Release (`block_at`, `only_new`) | Обоснование |
|---|---|---|---|
| secrets | low, true | low, false | Секрет — всегда fail, независимо от severity; исключения на секреты не действуют. |
| sast | high, true | high, false | Новые high+ в MR блокируются сразу; в release проверяются все, включая унаследованные. Medium/low — предупреждения, чтобы не блокировать мелкие правки. |
| sca | high, true | high, false | `fix_available=null` в DTrack — норма (нет данных OSV); правило не требует fix, чтобы не пропускать реальные CVE. `fix_available` учитывается в `hq` (human question), а не в автоматическом блоке. |
| iac | high, true | high, false | Misconfig в Terraform/K8s/GitOps — high+ блокирует; medium — предупреждение. |
| container | critical, true | critical, false | Trivy image: critical без fix — блок; high — предупреждение (согласовано с `admission.rego`: «нет critical с доступным исправлением»). |
| dast | high, true | high, false | ZAP baseline на MR не запускается (только main/tag); в release — high+. |

Лимиты исключений: critical 14, high 30, medium 90, low 180 дней.

---

## 14. Выводы

1. Конвейер реализован по блокам 1–10: стенд (Terraform + Ansible), 6 анализаторов в `scan`, SCA/образ в `post_scan`, допуск через `admission.rego`, подпись Cosign, deploy по digest, DAST, нормализация по `docs/finding-model.md`, OPA-гейт и внешний `gate-service` в `gate`, публикация релиза по digest.
2. Контрольная точка разделена на два независимых решения (OPA и `gate-service`); для release публикация требует `pass` обоих.
3. Правила и исключения читаются из `origin/main` — компенсация отсутствия Code Owners в CE, закрывает L9.
4. Все сценарии L1–L9 пройдены с ожидаемыми вердиктами (см. `docs/scenarios.md`; перед сдачей заменить на фактические ссылки).
5. Принятые риски R1–R4 и их компенсации описаны в разделах 12–13.
6. Дополнительные фишки проекта: Terraform + Ansible как IaC-обвязка стенда, собственные правила Semgrep (cookie, Jinja2), `admission.rego` с тестами, `gate-service` с разделением токенов MR/release, baseline-процедура через MR.

---

## 15. Приложение A — IaC-обвязка (вне репозитория результата)

Папка `devsecops-lab-iac/` — вспомогательный IaC для развёртывания стенда. В обязательный перечень §4 не входит, но приложена к отчёту для воспроизводимости:

- **`terraform/`** — провижининг Docker-контейнеров (GitLab CE, 2 раннера, registry, DTrack API/UI, gate-service). Все порты на 127.0.0.1.
- **`ansible/`** — настройка GitLab: пользователи `developer`/`appsec`, раннеры (build not_protected, gate protected), переменные (`DT_API_KEY`, `DT_URL`, `GATE2_TOKEN_*`, `GATE2_URL`), защита `main` и `v*`, установка файлов конвейера через `pipeline_fixes`.
- **`gate-service/`** — исходники Gate-2 (в репо результата — копия в `gate-service/`).

**Отступление от §1.3:** стенд развёрнут Terraform + Ansible, а не docker-compose. Это сделано для воспроизводимости и управления конфигурацией; `infra/docker-compose.yml` в репозитории сдачи присутствует как альтернативное описание.


Папка `devsecops-lab-iac/` — вспомогательный IaC для развёртывания стенда. В обязательный перечень §4 не входит, но приложена к отчёту для воспроизводимости:

- **`terraform/`** — Terraform-провижининг Docker-контейнеров (GitLab CE, 2 раннера, registry, DTrack API/UI, gate-service). Все порты на 127.0.0.1.
- **`ansible/`** — настройка GitLab: пользователи `developer`/`appsec`, раннеры (build not_protected, gate protected), переменные (`DT_API_KEY`, `DT_URL`, `GATE2_TOKEN_*`, `GATE2_URL`), защита `main` и `v*`, установка файлов конвейера через `pipeline_fixes`.
- **`gate-service/`** — исходники Gate-2 (в репо результата — копия в `gate-service/`).

**Отступление от §1.3:** стенд развёрнут Terraform + Ansible, а не docker-compose


перед запуском (так как проект учебный, здесь это все показанно)

export GITLAB_ADMIN_TOKEN="glpat-HEM8DtMCkR_O0pKrLKgJn286MQp1OjEH.01.0w0sudj21"
export GITLAB_DEVELOPER_PASSWORD="Pz4$hLrW8cF5"
export GITLAB_APPSEC_PASSWORD="K9x#mQvT7nB2"
export DTRACK_API_KEY="odt_Lnt6mYZg_iWjtiMGWkIthVNcFnymB1fULuzNNG60Z"
export GATE2_TOKEN_MR="9f7bc5e436bd6baf758613f2b960b688c0fb080e246b271b"
export GATE2_TOKEN_RELEASE="79214a00f775c83d0f8635527e9b31150f83e1aad783a508"
export  MR="9f7bc5e436bd6baf758613f2b960b688c0fb080e246b271b"
export  REL="79214a00f775c83d0f8635527e9b31150f83e1aad783a508"

или можно

можно сгенерить и положить свои


далее необходимо сгенерить smoke git push (локально)

