from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from argon2 import PasswordHasher
import sqlite3
import re
import os

# ==========================
# APP INITIALIZATION
# ==========================

app = FastAPI()

app.add_middleware(
    SessionMiddleware,
    secret_key="CHANGE_THIS_TO_VERY_STRONG_SECRET_KEY",
    https_only=True
)

templates = Jinja2Templates(directory="templates")

# ==========================
# DATABASE
# ==========================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "users.db")

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()

init_db()

# ==========================
# ROOT ROUTE
# ==========================

@app.get("/")
def root():
    return RedirectResponse("/login", status_code=302)

# ==========================
# ARGON2
# ==========================

ph = PasswordHasher()

# ==========================
# PASSWORD VALIDATION
# ==========================

COMMON_PASSWORDS = ["password", "123456", "qwerty", "admin123", "letmein"]

def validate_password(password: str):

    if len(password) < 12:
        return False, "Password must be at least 12 characters"

    if not re.search(r"[A-Z]", password):
        return False, "Must contain uppercase letter"

    if not re.search(r"[a-z]", password):
        return False, "Must contain lowercase letter"

    if not re.search(r"[0-9]", password):
        return False, "Must contain number"

    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Must contain special character"

    if password.lower() in COMMON_PASSWORDS:
        return False, "Common password not allowed"

    return True, "Strong password"

# ==========================
# REGISTER
# ==========================

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})

@app.post("/register")
def register(
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form(...)
):

    valid, message = validate_password(password)
    if not valid:
        return {"error": message}

    hashed_password = ph.hash(password)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            (username, hashed_password, role)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return {"error": "Username already exists"}
    finally:
        conn.close()

    return RedirectResponse("/login", status_code=302)

# ==========================
# LOGIN
# ==========================

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})

@app.post("/login")
def login(
    request: Request,
    username: str = Form(...),
    password: str = Form(...)
):

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        "SELECT password, role FROM users WHERE username=?",
        (username,)
    )

    user = cursor.fetchone()
    conn.close()

    if not user:
        return {"error": "User not found"}

    stored_password, role = user

    try:
        ph.verify(stored_password, password)
    except:
        return {"error": "Wrong password"}

    request.session["username"] = username
    request.session["role"] = role

    if role == "admin":
        return RedirectResponse("/admin", status_code=302)
    else:
        return RedirectResponse("/user", status_code=302)

# ==========================
# USER DASHBOARD
# ==========================

@app.get("/user", response_class=HTMLResponse)
def user_dashboard(request: Request):

    if not request.session.get("username"):
        return RedirectResponse("/login", status_code=302)

    return templates.TemplateResponse(
        "user_dashboard.html",
        {"request": request}
    )

# ==========================
# ADMIN DASHBOARD
# ==========================

@app.get("/admin", response_class=HTMLResponse)
def admin_dashboard(request: Request):

    if request.session.get("role") != "admin":
        return RedirectResponse("/login", status_code=302)

    return templates.TemplateResponse(
        "admin_dashboard.html",
        {"request": request}
    )

# ==========================
# LOGOUT
# ==========================

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=302)
