"""Учебный веб-сервис «Заметки» для сессионного задания курса
«Инструменты интеграции DevSecOps». Дефекты заложены намеренно."""
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app import db
from app.config import APP_NAME, APP_VERSION, DEBUG


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title=APP_NAME, version=APP_VERSION, debug=DEBUG, lifespan=lifespan)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")

# Сессии хранятся в памяти процесса: учебное упрощение.
SESSIONS: dict[str, dict] = {}




def current_user(request: Request):
    return SESSIONS.get(request.cookies.get("session_id", ""))


def render(request: Request, name: str, **context) -> HTMLResponse:
    template = templates.get_template(name)
    response = HTMLResponse(
        template.render(request=request, user=current_user(request), app_name=APP_NAME, **context)
    )
    if "visitor_id" not in request.cookies:
        # Cookie без флагов HttpOnly, Secure и SameSite.
        response.set_cookie("visitor_id", secrets.token_hex(8))
    return response


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "version": APP_VERSION})


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return render(request, "index.html", notes=db.public_notes())


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return render(request, "login.html", error=None)


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...)):
    user = db.find_user(email, password)
    if not user:
        return render(request, "login.html", error="Неверный e-mail или пароль")
    token = secrets.token_urlsafe(24)
    SESSIONS[token] = {"id": user["id"], "email": user["email"], "name": user["display_name"]}
    response = RedirectResponse("/", status_code=303)
    response.set_cookie("session_id", token)
    return response


@app.get("/logout")
def logout(request: Request):
    SESSIONS.pop(request.cookies.get("session_id", ""), None)
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie("session_id")
    return response


@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request):
    return render(request, "register.html", error=None)


@app.post("/register")
def register(request: Request, email: str = Form(...), password: str = Form(...),
             display_name: str = Form(...)):
    try:
        db.create_user(email, password, display_name)
    except Exception as exc:  # noqa: BLE001
        # Подробности ошибки уходят пользователю.
        return render(request, "register.html", error=f"Ошибка: {exc}")
    return RedirectResponse("/login", status_code=303)


@app.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = ""):
    notes = db.search_notes(q) if q else []
    return render(request, "search.html", query=q, notes=notes)


@app.get("/notes/new", response_class=HTMLResponse)
def new_note_form(request: Request):
    if not current_user(request):
        return RedirectResponse("/login", status_code=303)
    return render(request, "new_note.html")


@app.post("/notes")
def create_note(request: Request, title: str = Form(...), body: str = Form(...),
                is_public: bool = Form(False)):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    note_id = db.add_note(user["id"], title, body, is_public)
    return RedirectResponse(f"/notes/{note_id}", status_code=303)


@app.get("/notes/{note_id}", response_class=HTMLResponse)
def show_note(request: Request, note_id: int):
    note = db.get_note(note_id)
    # Проверки владельца нет: любой может открыть личную заметку по номеру.
    if not note:
        return HTMLResponse("Заметка не найдена", status_code=404)
    return render(request, "note.html", note=note)
