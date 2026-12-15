"""Работа с базой SQLite: схема, учебные данные и запросы."""
import hashlib
import sqlite3
from contextlib import closing

from app.config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 1
);
"""

SEED_USERS = [
    ("alice@notes.local", "Alice2026!", "Алиса"),
    ("bob@notes.local", "Bob2026!", "Борис"),
]

SEED_NOTES = [
    (1, "Добро пожаловать", "Это учебный сервис заметок курса DevSecOps.", 1),
    (1, "План на неделю", "Собрать конвейер и настроить контрольную точку.", 1),
    (2, "Личное", "Эта заметка не должна быть видна другим.", 0),
]


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    # Устаревший алгоритм без соли.
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def init_db() -> None:
    with closing(connect()) as conn:
        conn.executescript(SCHEMA)
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO users (email, password_hash, display_name) VALUES (?, ?, ?)",
                [(e, hash_password(p), n) for e, p, n in SEED_USERS],
            )
            conn.executemany(
                "INSERT INTO notes (owner_id, title, body, is_public) VALUES (?, ?, ?, ?)",
                SEED_NOTES,
            )
        conn.commit()


def find_user(email: str, password: str):
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, email, display_name FROM users WHERE email = ? AND password_hash = ?",
            (email, hash_password(password)),
        ).fetchone()


def create_user(email: str, password: str, display_name: str) -> None:
    with closing(connect()) as conn:
        conn.execute(
            "INSERT INTO users (email, password_hash, display_name) VALUES (?, ?, ?)",
            (email, hash_password(password), display_name),
        )
        conn.commit()


def public_notes():
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, title, body FROM notes WHERE is_public = 1 ORDER BY id DESC"
        ).fetchall()


def search_notes(query: str):
    # Строка запроса собирается из пользовательского ввода.
    with closing(connect()) as conn:
        sql = f"SELECT id, title, body FROM notes WHERE is_public = 1 AND title LIKE '%{query}%'"
        return conn.execute(sql).fetchall()


def get_note(note_id: int):
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT id, owner_id, title, body, is_public FROM notes WHERE id = ?", (note_id,)
        ).fetchone()


def add_note(owner_id: int, title: str, body: str, is_public: bool) -> int:
    with closing(connect()) as conn:
        cur = conn.execute(
            "INSERT INTO notes (owner_id, title, body, is_public) VALUES (?, ?, ?, ?)",
            (owner_id, title, body, int(is_public)),
        )
        conn.commit()
        return cur.lastrowid
