# devsecops-lab — стартовый репозиторий сессионного задания

Учебный веб-сервис «Заметки» для курса «Инструменты интеграции DevSecOps». Сервис намеренно содержит дефекты разных классов: в коде, в зависимостях, в Dockerfile, в инфраструктурном коде и в настройках HTTP. Задача студента — не исправлять сервис вручную, а построить конвейер, который эти дефекты находит и принимает по ним решение о допуске.

Сканировать сервис разрешено только на своём компьютере.

## Что умеет сервис

| Адрес | Назначение |
|---|---|
| `GET /` | Список публичных заметок |
| `GET /login`, `POST /login` | Форма входа |
| `GET /register`, `POST /register` | Регистрация |
| `GET /search?q=...` | Поиск заметок по названию |
| `GET /notes/new`, `POST /notes` | Создание заметки (после входа) |
| `GET /notes/{id}` | Просмотр заметки |
| `GET /health` | Проверка работоспособности, отвечает `{"status": "ok", "version": "<APP_VERSION>"}` |

Учебные пользователи: `alice@notes.local` / `Alice2026!`, `bob@notes.local` / `Bob2026!`.

## Структура

```
devsecops-lab/
├── app/                  # код сервиса (FastAPI, шаблоны Jinja2, SQLite)
├── tests/                # минимальные тесты (pytest)
├── requirements.txt      # зависимости сервиса
├── requirements-dev.txt  # зависимости для тестов
├── Dockerfile
├── deploy/
│   ├── k8s/              # манифесты Kubernetes (только анализ, кластер не нужен)
│   ├── terraform/        # Terraform (только анализ, облако не нужно)
│   └── gitops/           # описание приложения Argo CD (только анализ)
├── docs/
│   ├── finding-model.md  # контракт данных v1 — обязателен к соблюдению
│   └── threats.md        # перечень угроз для таблицы угроз
├── ci/                   # сюда студент помещает шаблоны джоб и скрипты
└── security/             # сюда — конфигурации анализаторов, правила допуска, исключения, baseline
```

## Локальный запуск

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
uvicorn app.main:app --port 8000
```

Через Docker:

```bash
docker build -t devsecops-lab:local .
docker run --rm -p 8000:8000 devsecops-lab:local
curl http://localhost:8000/health
```
