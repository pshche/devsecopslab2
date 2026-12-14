"""Настройки учебного сервиса «Заметки»."""
import os

APP_NAME = "Заметки"
APP_VERSION = os.environ.get("APP_VERSION", "0.1.0")

# Путь к файлу базы SQLite. В контейнере база создаётся при старте.
DB_PATH = os.environ.get("NOTES_DB_PATH", "/tmp/notes.db")

# Ключ подписи сессий. Значение задано прямо в коде — так делать нельзя.
SECRET_KEY = "notes-dev-secret-2026"

DEBUG = True
