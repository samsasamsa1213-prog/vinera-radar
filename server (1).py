# -*- coding: utf-8 -*-
"""
Vinera Radar Server — замена Sapebase на своём VPS.
Запуск:
  DATABASE_URL="postgresql://vinera:ПАРОЛЬ@localhost:5432/vinera_db" ./venv/bin/uvicorn server:app --host 0.0.0.0 --port 8000
Пароль базы НЕ хранится в коде — передаётся только в команде запуска.
"""
import os, json, uuid, hashlib, secrets
import datetime as dt

import psycopg2
import psycopg2.extras
from pydantic import BaseModel
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://vinera:Pumapuma1213@localhost:5432/vinera_db")
TURNSTILE_SECRET = os.environ.get("TURNSTILE_SECRET", "")  # если пусто — капча не проверяется
TASK_REWARD = int(os.environ.get("TASK_REWARD", "10"))      # награда за задание (юаны)
ADMIN_ROLES = {"admin", "owner", "moderator"}
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = FastAPI(title="Vinera Radar Server")
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

def get_conn():
    return psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)

# ---------- Схема: добываем недостающие колонки/таблицы при старте ----------

@app.on_event("startup")
def startup():
    with get_conn() as conn, conn.cursor() as cur:
        # если таблиц нет (чистая база) — создаём с нуля
        cur.execute("""
            CREATE TABLE IF NOT EXISTS profiles (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                username text UNIQUE, email text UNIQUE, password_hash text,
                role text DEFAULT 'user', is_banned boolean DEFAULT false,
                warnings int DEFAULT 0, total_markers int DEFAULT 0,
                balance bigint DEFAULT 0, active_nick text,
                inventory jsonb DEFAULT '{}'::jsonb,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vinera_markers (
                id bigserial PRIMARY KEY, type text, lat double precision,
                lng double precision, city text, author text,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vinera_requests (
                id bigserial PRIMARY KEY, username text, message text,
                status text DEFAULT 'pending', created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS reprimands (
                id bigserial PRIMARY KEY, username text, reason text,
                issued_by text, created_at timestamptz DEFAULT now()
            )""")
        # в существующую profiles добавляем всё, чего может не хватать
        for col, typ in [
            ("email", "text"), ("password_hash", "text"),
            ("balance", "bigint DEFAULT 0"), ("inventory", "jsonb DEFAULT '{}'::jsonb"),
            ("active_nick", "text"), ("role", "text DEFAULT 'user'"),
            ("is_banned", "boolean DEFAULT false"), ("warnings", "int DEFAULT 0"),
            ("total_markers", "int DEFAULT 0"),
        ]:
            cur.execute(f"ALTER TABLE profiles ADD COLUMN IF NOT EXISTS {col} {typ}")
        # сессии и выданные задания
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token text PRIMARY KEY, user_id text NOT NULL,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS user_tasks (
                id bigserial PRIMARY KEY, user_id text NOT NULL, task_id text NOT NULL,
                created_at timestamptz DEFAULT now(), UNIQUE(user_id, task_id)
            )""")
        conn.commit()

# ---------- Утилиты ----------

def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
    return f"{salt}${h.hex()}"

def check_password(password: str, stored: str) -> bool:
    try:
        salt, h = stored.split("$", 1)
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000)
        return secrets.compare_digest(calc.hex(), h)
    except Exception:
        return False

def new_session(cur, user_id: str) -> str:
    token = secrets.token_hex(32)
    cur.execute("INSERT INTO sessions (token, user_id) VALUES (%s, %s)", (token, str(user_id)))
    return token

def verify_captcha(token: Optional[str]):
    if not TURNSTILE_SECRET:
        return
    if not token:
        raise HTTPException(400, "Капча не пройдена")
    import urllib.request, urllib.parse
    data = urllib.parse.urlencode({
        "secret": TURNSTILE_SECRET, "response": token}).encode()
    try:
        with urllib.request.urlopen("https://challenges.cloudflare.com/turnstile/v0/siteverify", data, timeout=5) as r:
            ok = json.loads(r.read().decode()).get("success", False)
    except Exception:
        ok = False
    if not ok:
        raise HTTPException(400, "Капча не пройдена")

def current_user(authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    if not token:
        raise HTTPException(401, "Нет сессии")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""
            SELECT p.* FROM sessions s JOIN profiles p ON p.id::text = s.user_id
            WHERE s.token = %s""", (token,))
        user = cur.fetchone()
    if not user:
        raise HTTPException(401, "Сессия недействительна, войдите заново")
    if user.get("is_banned"):
        raise HTTPException(403, "Ваш аккаунт заблокирован")
    return user

def require_admin(user=Depends(current_user)):
    if (user.get("role") or "user").lower() not in ADMIN_ROLES:
        raise HTTPException(403, "Недостаточно прав")
    return user

def pub_profile(u: dict) -> dict:
    return {k: u.get(k) for k in ("id", "username", "email", "role", "is_banned",
                                  "warnings", "total_markers", "balance",
                                  "active_nick", "inventory")}

def profiles_id_is_uuid(cur) -> bool:
    cur.execute("""SELECT data_type FROM information_schema.columns
                   WHERE table_name='profiles' AND column_name='id'""")
    row = cur.fetchone()
    return bool(row) and row["data_type"] == "uuid"

# ---------- Модели запросов ----------

class AuthData(BaseModel):
    email: str
    username: Optional[str] = None
    password: str
    captchaToken: Optional[str] = None

class MarkerIn(BaseModel):
    type: str
    lat: float
    lng: float
    city: Optional[str] = None

class NickIn(BaseModel):
    active_nick: Optional[str] = None

class UsernameIn(BaseModel):
    username: str

class WarnIn(BaseModel):
    username: str
    reason: str = ""

class ReprimandIn(UsernameIn):
    reason: str = ""

class CoinsIn(BaseModel):
    username: str
    amount: int  # может быть отрицательным — забрать юаны

class BuyIn(BaseModel):
    item: str
    price: int

class TaskIn(BaseModel):
    task_id: str

class RequestIn(BaseModel):
    message: str = ""

# ---------- Здоровье и ст ----------

@app.get("/api/health")
def health():
    return {"status": "ok"}

@app.get("/")
def index():
    path = os.path.join(BASE_DIR, "index.html")
    if os.path.exists(path):
        return FileResponse(path)
    return {"status": "ok", "hint": "положите index.html рядом с server.py"}

# ---------- Авторизация ----------

@app.post("/api/register")
def register(data: AuthData):
    verify_captcha(data.captchaToken)
    if not data.email or not data.password or not data.username:
        raise HTTPException(400, "Заполните email, ник и пароль")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM profiles WHERE email=%s OR username=%s",
                    (data.email.strip(), data.username.strip()))
        if cur.fetchone():
            raise HTTPException(400, "Такой email или ник уже занят")
        ph = hash_password(data.password)
        if profiles_id_is_uuid(cur):
            uid = str(uuid.uuid4())
            cur.execute("""INSERT INTO profiles (id, username, email, password_hash, role)
                           VALUES (%s,%s,%s,%s,'user')""",
                        (uid, data.username.strip(), data.email.strip(), ph))
        else:
            cur.execute("""INSERT INTO profiles (username, email, password_hash, role)
                           VALUES (%s,%s,%s,'user')""",
                        (data.username.strip(), data.email.strip(), ph))
            cur.execute("SELECT id FROM profiles WHERE email=%s", (data.email.strip(),))
            uid = str(cur.fetchone()["id"])
        token = new_session(cur, uid)
        conn.commit()
    return {"token": token, "user": {"id": uid, "username": data.username.strip(), "role": "user"}}

@app.post("/api/login")
def login(data: AuthData):
    verify_captcha(data.captchaToken)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM profiles WHERE email=%s", (data.email.strip(),))
        user = cur.fetchone()
        if not user or not check_password(data.password, user.get("password_hash") or ""):
            raise HTTPException(401, "Неверный email или пароль")
        if user.get("is_banned"):
            raise HTTPException(403, "Ваш аккаунт заблокирован")
        token = new_session(cur, user["id"])
        conn.commit()
    return {"token": token, "user": pub_profile(user)}

@app.post("/api/logout")
def logout(authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE token=%s", (token,))
        conn.commit()
    return {"ok": True}

@app.get("/api/me")
def me(user=Depends(current_user)):
    return pub_profile(user)

@app.patch("/api/me")
def update_me(data: NickIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE profiles SET active_nick=%s WHERE id=%s",
                    (data.active_nick, user["id"]))
        conn.commit()
    return {"ok": True}

# ---------- Метки ----------

@app.get("/api/markers")
def list_markers(since: Optional[str] = None, limit: int = 500):
    with get_conn() as conn, conn.cursor() as cur:
        if since:
            cur.execute("""SELECT * FROM vinera_markers WHERE created_at >= %s
                           ORDER BY created_at DESC LIMIT %s""", (since, limit))
        else:
            cur.execute("SELECT * FROM vinera_markers ORDER BY created_at DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
    return {"markers": rows}

@app.post("/api/markers")
def create_marker(data: MarkerIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO vinera_markers (type, lat, lng, city, author)
                       VALUES (%s,%s,%s,%s,%s) RETURNING *""",
                    (data.type, data.lat, data.lng, data.city, user["username"]))
        row = cur.fetchone()
        cur.execute("UPDATE profiles SET total_markers = COALESCE(total_markers,0) + 1 WHERE id=%s",
                    (user["id"],))
        conn.commit()
    return {"marker": row}

@app.delete("/api/markers/{marker_id}")
def delete_marker(marker_id: int, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM vinera_markers WHERE id=%s", (marker_id,))
        m = cur.fetchone()
        if not m:
            raise HTTPException(404, "Метка не найдена")
        is_admin = (user.get("role") or "").lower() in ADMIN_ROLES
        if m.get("author") != user["username"] and not is_admin:
            raise HTTPException(403, "Можно удалять только свои метки")
        cur.execute("DELETE FROM vinera_markers WHERE id=%s", (marker_id,))
        conn.commit()
    return {"ok": True}

@app.post("/api/markers/clear-otboy")
def clear_otboy(user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT id FROM vinera_markers WHERE type='Отбой'
                       ORDER BY created_at DESC LIMIT 50""")
        ids = [r["id"] for r in cur.fetchall()]
        for i in ids:
            cur.execute("DELETE FROM vinera_markers WHERE id=%s", (i,))
        conn.commit()
    return {"deleted": len(ids)}

# ---------- Заявки ----------

@app.get("/api/requests/my")
def my_request(user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT id, status, message, created_at FROM vinera_requests
                       WHERE username=%s ORDER BY created_at DESC LIMIT 1""",
                    (user["username"],))
        row = cur.fetchone()
    return {"request": row}

@app.post("/api/requests")
def create_request(data: RequestIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO vinera_requests (username, message) VALUES (%s,%s)",
                    (user["username"], data.message))
        conn.commit()
    return {"ok": True}

# ---------- Юаны, магазин и задания ----------

@app.post("/api/shop/buy")
def buy(data: BuyIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT balance, inventory FROM profiles WHERE id=%s FOR UPDATE", (user["id"],))
        p = cur.fetchone()
        bal = int(p.get("balance") or 0)
        if bal < data.price:
            raise HTTPException(400, "Недостаточно юанов")
        inv = p.get("inventory") or {}
        if isinstance(inv, str):
            inv = json.loads(inv)
        inv[data.item] = inv.get(data.item, 0) + 1
        cur.execute("UPDATE profiles SET balance=%s, inventory=%s::jsonb WHERE id=%s",
                    (bal - data.price, json.dumps(inv), user["id"]))
        conn.commit()
        return {"balance": bal - data.price, "inventory": inv}

@app.post("/api/tasks/claim")
def claim_task(data: TaskIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM user_tasks WHERE user_id=%s AND task_id=%s",
                    (str(user["id"]), data.task_id))
        if cur.fetchone():
            raise HTTPException(400, "Задание уже выполнено")
        cur.execute("INSERT INTO user_tasks (user_id, task_id) VALUES (%s,%s)",
                    (str(user["id"]), data.task_id))
        cur.execute("UPDATE profiles SET balance = COALESCE(balance,0) + %s WHERE id=%s",
                    (TASK_REWARD, user["id"]))
        cur.execute("SELECT balance FROM profiles WHERE id=%s", (user["id"],))
        bal = int(cur.fetchone()["balance"])
        conn.commit()
    return {"balance": bal, "reward": TASK_REWARD}

# ---------- Админка: баны, выговоры, роли, юаны ----------

@app.post("/api/admin/ban")
def admin_ban(data: UsernameIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE profiles SET is_banned=true WHERE username=%s", (data.username,))
        conn.commit()
    return {"ok": True}

@app.post("/api/admin/unban")
def admin_unban(data: UsernameIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE profiles SET is_banned=false WHERE username=%s", (data.username,))
        conn.commit()
    return {"ok": True}

@app.post("/api/admin/warn")
def admin_warn(data: WarnIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET warnings = COALESCE(warnings,0) + 1
                       WHERE username=%s RETURNING warnings""", (data.username,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Пользователь не найден")
        cur.execute("""INSERT INTO reprimands (username, reason, issued_by)
                       VALUES (%s,%s,%s)""", (data.username, data.reason, admin["username"]))
        conn.commit()
    return {"ok": True, "warnings": row["warnings"]}

@app.post("/api/admin/reprimand")
def admin_reprimand(data: ReprimandIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO reprimands (username, reason, issued_by)
                       VALUES (%s,%s,%s)""", (data.username, data.reason, admin["username"]))
        conn.commit()
    return {"ok": True}

@app.get("/api/admin/reprimands")
def admin_reprimands(username: Optional[str] = None, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        if username:
            cur.execute("""SELECT * FROM reprimands WHERE username=%s
                           ORDER BY created_at DESC LIMIT 100""", (username,))
        else:
            cur.execute("SELECT * FROM reprimands ORDER BY created_at DESC LIMIT 100")
        rows = cur.fetchall()
    return {"reprimands": rows}

@app.post("/api/admin/coins")
def admin_coins(data: CoinsIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET balance = COALESCE(balance,0) + %s
                       WHERE username=%s RETURNING balance""", (data.amount, data.username))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Пользователь не найден")
        conn.commit()
    return {"ok": True, "balance": int(row["balance"])}

@app.post("/api/admin/role")
def admin_role(data: dict, admin=Depends(require_admin)):
    username = (data or {}).get("username")
    role = (data or {}).get("role")
    if not username or not role:
        raise HTTPException(400, "Нужны username и role")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE profiles SET role=%s WHERE username=%s", (role, username))
        conn.commit()
    return {"ok": True}

@app.post("/api/admin/delete-marker")
def admin_delete_marker(data: dict, admin=Depends(require_admin)):
    marker_id = (data or {}).get("id")
    if marker_id is None:
        raise HTTPException(400, "Нужен id метки")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM vinera_markers WHERE id=%s", (marker_id,))
        conn.commit()
    return {"ok": True}

# ---------- Профиль другого пользователя (поиск по нику) ----------

@app.get("/api/profile/{username}")
def profile_by_name(username: str, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT username, role, is_banned, warnings,
                              total_markers, balance, active_nick
                       FROM profiles WHERE username=%s""", (username,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(404, "Пользователь не найден")
    return {"profile": row}
