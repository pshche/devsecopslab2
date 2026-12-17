# REPORT — devsecops-lab

## 1. Схема конвейера
scan (6 parallel) → post_scan (2) → registry_admit → sign → verify → deploy → dast → aggregate → gate (gate1 + gate2) → release (tag)

## 2. Блок 1 — Стенд
- Terraform `terraform/main.tf`: GitLab CE, 2 раннера, registry, DTrack 4.14, gate-service. Порты только 127.0.0.1.
- Раннеры: build (not_protected, docker.sock), gate (protected, без docker.sock).
- Матрица: `docs/check-matrix.md`. Угрозы: `docs/threat-table.md`.

## 3. Блок 2 — Секреты и SAST
- Gitleaks pre-commit + CI (MR diff / main+tag full history).
- Semgrep: diff-aware MR, 3 кастомных правила + тесты.
- `semgrep-test.yml` — тесты правил при changes.

## 4. Блок 3 — SBOM и DTrack
- cdxgen → CycloneDX → DTrack (upload/wait/lookup/fetch).
- `DT_API_KEY` в masked+protected variable.
- `fix_available=null` → manual_review (см. `security.rego`).

## 5. Блок 4 — IaC, образ, допуск
- trivy-config (IaC), build-image, trivy-image + SBOM образа.
- admission.rego (deny critical с `FixAvailable=true`) + тесты.
- admit.sh → digest в registry → `artifacts/image/digest.txt`.
- Argo CD: `deploy/gitops/{application,appproject,argocd-rbac-cm}.yaml`.

## 6. Блок 5 — Подпись
- Cosign ключи в protected vars, sign + attest SBOM, verify перед deploy/release.
- Без tlog: потерянные гарантии — в `docs/cosign-no-tlog.md`.

## 7. Блок 6 — Deploy и DAST
- Deploy по digest, уникальный порт, APP_VERSION=SHA, healthcheck.
- dotenv `deploy.env` → DAST_TARGET_URL.
- ZAP baseline с timeout, cleanup в `.post` с `when: always`.

## 8. Блок 7 — Единый формат
- normalize.py по `finding-model.md` (check, layer, location-объект, sources-объекты).
- aggregate.py (fingerprint, max severity), coverage.json + exit codes 0/12/22.
- diff-baseline (new/existing/resolved), report.py (summary.json + .md).
- baseline: `security/baseline/findings.json` (принят через MR после первого зелёного main).

## 9. Блок 8 — Gate-1 (OPA)
- data.json: пороги для MR/release по check-классам.
- security.rego: pass/manual_review/fail + 5 списков.
- Исключения: `security/exceptions/*.yaml`.
- Правила из `origin/main`, exit codes 0/30/1/2 + `allow_failure: [30]`.
- `opa test` ≥85% + 8 сценариев (`policy-test.yml`).

## 10. Блок 9 — Gate-2 (сервис)
- `gate-service/app.py`: POST/GET, 409, JSONL audit, Bearer MR≠release.
- `gate2-call.sh`: retry, fail-open MR / fail-closed release.
- Release требует pass от обоих гейтов.

## 11. Блок 10 — Защита и сценарии
- protected main, protected tags v*, MR pipeline required.
- release only on tags + gate runner, protected vars.
- crane copy (digest не меняется).

### Живые сценарии
| # | Сценарий | Gate-1 | Gate-2 | Итог |
|---|---|---|---|---|
| L1 | Безопасная правка | pass | pass | merge |
| L2 | SQLi | fail | fail | blocked |
| L3 | Секрет | fail | fail | blocked |
| L4 | Уязвимая зависимость | fail | fail | blocked |
| L4a | Исключение | pass | pass | merge |
| L4b | owner=approved_by | fail | fail | blocked |
| L5 | DAST fail | manual_review | pass | manual |
| L6 | v0.9.0 (tech debt) | fail | fail | no release |
| L7 | v1.0.0 (fixed) | pass | pass | released |
| L8 | Gate-2 down | pass (MR warn) | fail (tag) | MR ok, tag no release |
| L9 | policy change + SQLi | fail | fail | blocked |

### Метрики
(из `metrics.py` — распределение вердиктов, доля сбоев, исключения, расхождения)

## 12. Выводы и ограничения
(что не получилось, почему, что пробовали)