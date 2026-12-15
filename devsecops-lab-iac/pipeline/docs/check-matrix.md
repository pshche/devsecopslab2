# Матрица проверок

| Проверка | Инструмент | Job | Стадия | Когда | Режим | Бюджет | Отчёт |
|---|---|---|---|---|---|---|---|
| Секреты CI | Gitleaks 8.30.x | gitleaks | secrets | MR/main/tag/schedule | предупреждает | 5m | artifacts/secrets/raw.json |
| Секреты pre-commit | Gitleaks | .pre-commit-config.yaml | local | commit | **блокирует** | — | — |
| SAST | Semgrep 1.180.x | semgrep | sast | MR/main/tag/schedule | предупреждает | 10m | artifacts/sast/raw.json |
| SBOM | cdxgen 13.x | sbom | sbom | MR/main/tag/schedule | предупреждает | 10m | artifacts/sbom/ |
| SCA | DTrack 4.14.x | sca | sca | MR/main/tag/schedule | предупреждает | 15m | reports/sca/ |
| IaC | Trivy 0.75.x | trivy-config | iac | MR/main/tag/schedule | предупреждает | 10m | artifacts/iac/ |
| Образ | Trivy 0.75.x | trivy-image | image_scan | main/tag | предупреждает | 15m | artifacts/image/trivy.json |
| Допуск | admit.sh+OPA | registry-admit | registry_admit | main/tag | **блокирует** | 10m | digest |
| Подпись | Cosign 2.6.x | cosign-sign | sign | main/tag | предупреждает | 5m | signature |
| Verify | Cosign 2.6.x | cosign-verify | verify | main/tag | предупреждает | 5m | artifacts/signature/ |
| Deploy | docker | deploy | deploy | main/tag | **блокирует** | 10m | deploy.env |
| DAST | ZAP stable | dast | dast | main/tag | предупреждает | 6m | artifacts/dast/ |
| Gate-1 | OPA 1.21.x | gate1 | gate1_opa | MR/main/tag | **блокирует** | 5m | artifacts/gate1/ |
| Gate-2 | gate-service | gate2 | gate2_external | MR/main/tag | **блокирует** | 5m | artifacts/gate2/ |
| Релиз | crane | release | release | tag | **блокирует** | 10m | digest |
