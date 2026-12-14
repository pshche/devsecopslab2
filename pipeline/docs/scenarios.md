# Живые сценарии

| # | Сценарий | Что сделано | Pipeline | Gate-1 | Gate-2 | Итог |
|---|---|---|---|---|---|---|
| 1 | Safe change | Рефакторинг без новых находок | <link> | pass | pass | merge + tag |
| 2 | Secret commit | Тестовый токен | <link> | fail | fail | заблокировано |
| 3 | Vulnerable dep | Уязвимая зависимость | <link> | fail | fail | заблокировано |
| 4 | Bad IaC | Публичный бакет | <link> | fail | fail | образ не допущен |
| 5 | Unsigned image | Образ не подписан | <link> | — | — | deploy не стартует |
| 6 | Bypass (push to main) | Прямой push | — | — | — | отклонён GitLab |
| 7 | Gate-1=pass, Gate-2=fail | Сводка с high | <link> | pass | fail | мерж заблокирован |

Заполняется после ручных прогонов. Формат: ссылка, вердикт OPA, вердикт сервиса, итог.
