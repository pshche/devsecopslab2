# Контракт данных v1: модель находки и вход контрольной точки

Документ фиксирует единый формат, в котором все шаги конвейера передают результаты друг другу. Скрипты нормализации, агрегации, сравнения с базовым результатом, сводного отчёта, контрольной точки OPA и внешнего сервиса работают только с этим форматом. Сырые отчёты инструментов сохраняются как артефакты, но дальше шага нормализации не передаются.

Контракт согласует примеры кода из лекций модулей 1–4. Если имя поля в лекции отличается от указанного ниже, используйте имя из этого документа.

## 1. Нормализованная находка

Файл `reports/security/normalized-findings.json` содержит JSON-массив объектов следующего вида.

| Поле | Тип | Обязательно | Значение |
|---|---|---|---|
| `schema_version` | строка | да | Всегда `"1.0"` |
| `fingerprint` | строка | да | Устойчивый отпечаток находки, правила построения — в разделе 3 |
| `tool` | строка | да | Источник: `gitleaks`, `semgrep`, `dependency-track`, `checkov`, `trivy-config`, `trivy-image`, `zap` |
| `tool_version` | строка или `null` | да | Версия инструмента, которым получен отчёт |
| `check` | строка | да | Класс проверки: `secrets`, `sast`, `sca`, `iac`, `container`, `dast` |
| `layer` | строка | да | Слой: `static` (secrets, sast, sca), `iac`, `container`, `runtime` (dast) |
| `rule_id` | строка | да | Идентификатор правила, CVE/GHSA или plugin id |
| `severity` | строка | да | Одно из: `critical`, `high`, `medium`, `low`, `info`, `unknown` |
| `title` | строка | да | Короткое описание для человека |
| `location` | объект | да | Где находка, поля зависят от класса — раздел 2 |
| `fix_available` | логическое или `null` | да | Есть ли исправленная версия (для `sca` и `container`), иначе `null` |
| `kev` | логическое | да | Входит ли уязвимость в каталог активно эксплуатируемых; если данных нет — `false` |
| `sources` | массив | да | Список `{"tool": ..., "raw_ref": ...}`; после агрегации может содержать несколько источников |

`raw_ref` — ссылка на место в сыром отчёте, например `reports/sast/semgrep.json#results[3]`.

Значения секретов в нормализованный формат не попадают ни в каком виде.

## 2. Поле `location`

| `check` | Обязательные поля |
|---|---|
| `secrets` | `file`, `line`, `commit` |
| `sast` | `file`, `line` |
| `sca` | `component`, `version`, `purl` |
| `iac` | `file`, `resource` |
| `container` | `image` (ссылка с digest), `component`, `version` |
| `dast` | `url`, `method` |

Отсутствующее значение записывается как `null`, а не пропускается.

## 3. Отпечаток (`fingerprint`)

Отпечаток — SHA-256 в шестнадцатеричном виде от строки, в которой части соединены символом `|`. Номер строки и адрес стенда в отпечаток не входят: они меняются при каждом рефакторинге и каждом развёртывании.

| `check` | Состав строки для хеширования |
|---|---|
| `secrets` | `secrets` \| `rule_id` \| `file` \| `commit` |
| `sast` | `sast` \| `rule_id` \| `file` \| SHA-256 нормализованного фрагмента кода (строки находки без лишних пробелов) |
| `sca` | `sca` \| `rule_id` \| `purl` |
| `iac` | `iac` \| `rule_id` \| `file` \| `resource` |
| `container` | `container` \| `rule_id` \| `component` \| `version` |
| `dast` | `dast` \| `rule_id` \| путь URL без схемы, хоста и порта \| `method` |

Для `sca` и `container` один и тот же CVE в одном компоненте от разных источников даёт один отпечаток. Агрегатор объединяет такие записи, сохраняет оба источника в `sources` и выбирает более высокую критичность.

## 4. Сопоставление критичности

| Источник | Исходное значение | Нормализованное |
|---|---|---|
| Semgrep | `ERROR` / `WARNING` / `INFO` | `high` / `medium` / `low` |
| Gitleaks | любая находка | `critical` |
| Dependency-Track | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO` / `UNASSIGNED` | соответственно, `UNASSIGNED` → `unknown` |
| Checkov | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`; без уровня | соответственно; без уровня → `medium` |
| Trivy | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNKNOWN` | соответственно |
| ZAP | `riskcode` 3 / 2 / 1 / 0 | `high` / `medium` / `low` / `info` |

Нестандартное или пустое значение превращается в `unknown`. Контрольная точка считает `unknown` максимальной критичностью.

## 5. Манифест покрытия

Файл `reports/security/collection-status.json`:

```json
{
  "schema_version": "1.0",
  "expected_sources": ["secrets", "sast", "sca", "iac", "container", "dast"],
  "present_sources": ["secrets", "sast", "sca", "iac", "container"],
  "missing_sources": ["dast"],
  "reasons": {"dast": "stage-not-ready"}
}
```

Коды завершения шага сбора: `0` — все источники получены; `12` — часть источников отсутствует; `22` — нет ни одного источника или отчёт не разбирается.

## 6. Дельта относительно базового результата

Файл `reports/security/delta.json` содержит только отпечатки:

```json
{
  "baseline_id": "main@3f2a9c1",
  "new": ["<fingerprint>", "..."],
  "unchanged": ["<fingerprint>"],
  "resolved": ["<fingerprint>"]
}
```

Базовый результат хранится в `security/baseline/findings.json` (массив нормализованных находок) и обновляется только через merge request.

## 7. Вход контрольной точки

Файл `reports/security/gate-input.json`:

```json
{
  "schema_version": "1.0",
  "context": {"gate": "merge_request", "sha": "...", "ref": "...", "pipeline_id": "..."},
  "coverage": {"missing": []},
  "findings": [
    {"fingerprint": "...", "check": "sast", "severity": "high", "delta": "new",
     "fix_available": null, "kev": false, "rule_id": "...", "tool": "semgrep"}
  ],
  "exceptions": []
}
```

`context.gate` принимает значения `merge_request` или `release`. Поле `delta` у находки — `new` или `unchanged`.

## 8. Исключение

Файл `security/exceptions/<id>.yaml`:

```yaml
id: EXC-2026-001
fingerprint: "<fingerprint>"
reason: "Почему риск временно принимается и какая мера его снижает"
owner: team-notes
approved_by: appsec-lead
ticket: SEC-101
created: "2026-11-20T00:00:00Z"
expires: "2026-12-04T00:00:00Z"
```

Все поля обязательны. `owner` и `approved_by` не могут совпадать. На находки класса `secrets` исключения не действуют.

## 9. Решение контрольной точки

Файл `reports/security/gate-decision.json` содержит как минимум поля `verdict` (`pass`, `manual_review`, `fail`), `gate`, `policy_version`, `violations`, `reviews`, `waived`, `warnings`, `errors`.

Коды завершения джобы контрольной точки: `0` — pass, `30` — manual_review, `1` — fail, `2` — ошибка самой контрольной точки.
