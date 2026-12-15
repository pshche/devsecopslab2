# Угрозы T01–T14

| ID | Угроза | Мера | Где | Что при срабатывании |
|---|---|---|---|---|
| T01 | Секрет в репо | Gitleaks pre-commit + CI | .pre-commit-config.yaml; ci/security/secrets.yml | pre-commit блокирует; в CI Gate-1 fail |
| T02 | Уязвимость в коде | Semgrep + custom | ci/security/sast.yml; security/tools/semgrep | Gate-1 fail при new.high/critical |
| T03 | Уязвимая зависимость | cdxgen→DTrack | ci/security/{sbom,sca}.yml | Gate-1 fail при critical/high |
| T04 | Плохой IaC | Trivy fs | ci/security/iac.yml | Gate-1 fail |
| T05 | Уязвимый образ | Trivy image + admit | ci/security/{image,registry}.yml | образ не пушится при critical |
| T06 | Неподписанный образ | Cosign sign/verify | ci/security/{sign,verify}.yml | deploy не стартует |
| T07 | Подмена SBOM | Cosign attest | ci/security/sign.yml | verify-attestation fail |
| T08 | Runtime-уязвимость | ZAP baseline | ci/security/dast.yml | Gate-1 fail при high |
| T09 | Обход policy | Protected branch + CODEOWNERS | GitLab settings; docs/hardening | MR не мержится без approvals |
| T10 | Обход Gate-2 | HMAC + audit-log | gate-service/app.py | 401/403, аудит-строка |
| T11 | Секреты в логах | masked vars | GitLab Variables | job падает на grep-гарде |
| T12 | Компрометация build-раннера | not_protected | runner config | нет доступа к protected vars |
| T13 | Подмена тега | digest-only deploy | ci/scripts/deploy.sh | deploy строго по digest |
| T14 | Тишина = 0 находок | coverage-поле | ci/scripts/normalize.py | tool_error → Gate-1 fail |

## Принятые риски

| ID | Риск | Компенсация |
|---|---|---|
| R1 | Build-раннер имеет доступ к docker.sock | not_protected, без protected vars, privileged=false |
| R2 | network_mode=host | 127.0.0.1 only, изолированная сеть lab |
| R3 | DTrack H2 | персистентный volume, миграция на PostgreSQL при production |
| R4 | Версии из задания могут отсутствовать | все версии в ci/versions.yml и terraform/variables.tf |

## ГОСТ Р 56939-2024
Gitleaks — п. 5.15 (секреты); остальные — процессы контроля безопасности в CI/CD.
