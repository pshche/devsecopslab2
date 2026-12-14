"""Минимальные проверки работоспособности сервиса."""
import os
import tempfile

os.environ["NOTES_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


def test_health():
    with TestClient(app) as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


def test_index_lists_public_notes():
    with TestClient(app) as client:
        response = client.get("/")
        assert response.status_code == 200
        assert "Добро пожаловать" in response.text


def test_login_with_seed_user():
    with TestClient(app) as client:
        response = client.post("/login", data={"email": "alice@notes.local", "password": "Alice2026!"},
                               follow_redirects=False)
        assert response.status_code == 303
        assert "session_id" in response.cookies
