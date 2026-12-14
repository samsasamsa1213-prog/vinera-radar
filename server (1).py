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
from typing import Optional, Any

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://vinera:Pumapuma1213@localhost:5432/vinera_db")
TURNSTILE_SECRET = os.environ.get("TURNSTILE_SECRET", "")  # если пусто — капча не проверяется
TASK_REWARD = int(os.environ.get("TASK_REWARD", "10"))      # награда за задание (юаны)
ADMIN_ROLES = {"admin", "owner", "moderator"}
FIRST_ADMIN = os.environ.get("FIRST_ADMIN", "vineraq")      # первый логин становится админом
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PARSER_TOKEN = os.environ.get("PARSER_TOKEN", "vinera-parser-2026-token")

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
                is_approved boolean DEFAULT false,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vinera_markers (
                id bigserial PRIMARY KEY, type text, lat double precision,
                lng double precision, city text, author text,
                origin text, dest text, bearing text,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vinera_requests (
                id bigserial PRIMARY KEY, username text, message text, city text,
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
            ("total_markers", "int DEFAULT 0"), ("is_approved", "boolean DEFAULT false"),
        ]:
            cur.execute(f"ALTER TABLE profiles ADD COLUMN IF NOT EXISTS {col} {typ}")
        for col, typ in [("city", "text"), ("status", "text DEFAULT 'pending'")]:
            cur.execute(f"ALTER TABLE vinera_requests ADD COLUMN IF NOT EXISTS {col} {typ}")
        for col, typ in [("origin", "text"), ("dest", "text"), ("bearing", "text")]:
            cur.execute(f"ALTER TABLE vinera_markers ADD COLUMN IF NOT EXISTS {col} {typ}")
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
                                  "active_nick", "inventory", "is_approved")}

def profiles_id_is_uuid(cur) -> bool:
    cur.execute("""SELECT data_type FROM information_schema.columns
                   WHERE table_name='profiles' AND column_name='id'""")
    row = cur.fetchone()
    return bool(row) and row["data_type"] == "uuid"

def rows_to_json(rows) -> list:
    out = []
    for r in rows or []:
        item = {}
        for k, v in r.items():
            if isinstance(v, (dt.datetime, dt.date)):
                item[k] = v.isoformat()
            elif k == "inventory" and isinstance(v, str):
                try: item[k] = json.loads(v)
                except Exception: item[k] = v
            elif isinstance(v, uuid.UUID):
                item[k] = str(v)
            else:
                item[k] = v
        out.append(item)
    return out

def row_to_json(r) -> dict:
    return (rows_to_json([r]) or [{}])[0] if r else {}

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
    origin: Optional[str] = None
    dest: Optional[str] = None
    bearing: Optional[str] = None
    author: Optional[str] = None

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
    city: Optional[str] = None
    username: Optional[str] = None

class ParserMarkerIn(BaseModel):
    type: str
    lat: float
    lng: float
    city: Optional[str] = None
    origin: Optional[str] = None
    dest: Optional[str] = None
    bearing: Optional[str] = None

# ---------- Здоровье и ст ----------

@app.get("/api/health")
def health():
    return {"status": "ok"}

@app.get("/api.js")
def api_js():
    path = os.path.join(BASE_DIR, "api.js")
    if os.path.exists(path):
        return FileResponse(path, media_type="application/javascript")
    return FileResponse(os.path.join(BASE_DIR, "index.html"))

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
    username = data.username.strip()
    email = data.email.strip().lower()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM profiles WHERE lower(email)=%s OR lower(username)=%s",
                    (email, username.lower()))
        if cur.fetchone():
            raise HTTPException(400, "Такой email или ник уже занят")
        # первый Vineraq становится админом
        cur.execute("SELECT count(*) AS c FROM profiles")
        is_first_admin = (int(cur.fetchone()["c"]) == 0 and username.lower() == FIRST_ADMIN.lower())
        cur.execute("SELECT count(*) AS c FROM profiles WHERE lower(username)=%s", (FIRST_ADMIN.lower(),))
        if cur.fetchone()["c"] > 0 and username.lower() == FIRST_ADMIN.lower():
            is_first_admin = True
        ph = hash_password(data.password)
        if profiles_id_is_uuid(cur):
            uid = str(uuid.uuid4())
            cur.execute("""INSERT INTO profiles (id, username, email, password_hash, role, is_approved)
                           VALUES (%s,%s,%s,%s,%s,%s)""",
                        (uid, username, email, ph, "admin" if is_first_admin else "user",
                         is_first_admin))
        else:
            cur.execute("""INSERT INTO profiles (username, email, password_hash, role, is_approved)
                           VALUES (%s,%s,%s,%s,%s)""",
                        (username, email, ph, "admin" if is_first_admin else "user",
                         is_first_admin))
            cur.execute("SELECT id FROM profiles WHERE lower(email)=%s", (email,))
            uid = str(cur.fetchone()["id"])
        token = new_session(cur, uid)
        conn.commit()
    return {"token": token,
            "user": {"id": uid, "username": username,
                     "role": "admin" if is_first_admin else "user"}}

@app.post("/api/login")
def login(data: AuthData):
    verify_captcha(data.captchaToken)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM profiles WHERE lower(email)=%s", (data.email.strip().lower(),))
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
    return {"markers": rows_to_json(rows)}

@app.post("/api/markers")
def create_marker(data: MarkerIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO vinera_markers (type, lat, lng, city, author, origin, dest, bearing)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                    (data.type, data.lat, data.lng, data.city, user["username"],
                     data.origin, data.dest, data.bearing))
        row = cur.fetchone()
        cur.execute("UPDATE profiles SET total_markers = COALESCE(total_markers,0) + 1 WHERE id=%s",
                    (user["id"],))
        conn.commit()
    return {"marker": row_to_json(row)}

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
        cur.execute("""SELECT id, status, message, city, created_at FROM vinera_requests
                       WHERE username=%s ORDER BY created_at DESC LIMIT 1""",
                    (user["username"],))
        row = cur.fetchone()
    return {"request": row_to_json(row)}

@app.post("/api/requests")
def create_request(data: RequestIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO vinera_requests (username, message, city)
                       VALUES (%s,%s,%s)""",
                    (user["username"], data.message, data.city))
        conn.commit()
    return {"ok": True}

# ---------- Юаны, магазин и задания ----------

SHOP_ITEMS = {
    "nick_rare": 100, "nick_gold": 300,
    "role_operator": 50, "role_legend": 200, "role_sponsor": 500,
}

@app.post("/api/shop/buy")
def buy(data: BuyIn, user=Depends(current_user)):
    price = SHOP_ITEMS.get(data.item, data.price)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT balance, inventory FROM profiles WHERE id=%s FOR UPDATE", (user["id"],))
        p = cur.fetchone()
        bal = int(p.get("balance") or 0)
        if bal < price:
            raise HTTPException(400, "Недостаточно юанов")
        inv = p.get("inventory") or {}
        if isinstance(inv, str):
            inv = json.loads(inv)
        inv[data.item] = inv.get(data.item, 0) + 1
        if data.item.startswith("nick_"):
            cur.execute("UPDATE profiles SET balance=%s, inventory=%s::jsonb, active_nick=%s WHERE id=%s",
                        (bal - price, json.dumps(inv), data.item, user["id"]))
        else:
            cur.execute("UPDATE profiles SET balance=%s, inventory=%s::jsonb WHERE id=%s",
                        (bal - price, json.dumps(inv), user["id"]))
        conn.commit()
        return {"balance": bal - price, "inventory": inv}

TASKS = [("task_m5", 5, 50), ("task_m10", 10, 100), ("task_m15", 15, 150),
         ("task_m20", 20, 200), ("task_m25", 25, 250), ("task_m30", 30, 300),
         ("task_m40", 40, 400), ("task_m50", 50, 500), ("task_m60", 60, 600),
         ("task_m70", 70, 700), ("task_m80", 80, 800), ("task_m90", 90, 900),
         ("task_m100", 100, 1000)]
TASK_MAP = {t[0]: (t[1], t[2]) for t in TASKS}

@app.get("/api/tasks")
def tasks(user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT total_markers FROM profiles WHERE id=%s", (user["id"],))
        p = cur.fetchone()
        cur.execute("SELECT task_id FROM user_tasks WHERE user_id=%s", (str(user["id"]),))
        claimed = [r["task_id"] for r in cur.fetchall()]
        result = []
        for tid, need, reward in TASKS:
            result.append({"id": tid, "need": need, "reward": reward,
                           "done": int(p["total_markers"] or 0),
                           "claimed": tid in claimed})
    return {"tasks": result}

@app.post("/api/tasks/claim")
def claim_task(data: TaskIn, user=Depends(current_user)):
    if data.task_id not in TASK_MAP:
        raise HTTPException(404, "Задание не найдено")
    need, reward = TASK_MAP[data.task_id]
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT total_markers FROM profiles WHERE id=%s", (user["id"],))
        done = int((cur.fetchone().get("total_markers") or 0))
        if done < need:
            raise HTTPException(400, "Задание ещё не выполнено")
        cur.execute("SELECT 1 FROM user_tasks WHERE user_id=%s AND task_id=%s",
                    (str(user["id"]), data.task_id))
        if cur.fetchone():
            raise HTTPException(400, "Награда уже получена")
        cur.execute("INSERT INTO user_tasks (user_id, task_id) VALUES (%s,%s)",
                    (str(user["id"]), data.task_id))
        cur.execute("UPDATE profiles SET balance = COALESCE(balance,0) + %s WHERE id=%s",
                    (reward, user["id"]))
        cur.execute("SELECT balance FROM profiles WHERE id=%s", (user["id"],))
        bal = int(cur.fetchone()["balance"])
        conn.commit()
    return {"balance": bal, "reward": reward}

@app.post("/api/gift")
def gift(user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT 1 FROM user_tasks WHERE user_id=%s AND task_id='gift'""",
                    (str(user["id"]),))
        if cur.fetchone():
            raise HTTPException(400, "Подарок уже получен")
        cur.execute("""INSERT INTO user_tasks (user_id, task_id) VALUES (%s,'gift')""",
                    (str(user["id"]),))
        cur.execute("""UPDATE profiles SET balance = COALESCE(balance,0) + 50
                       WHERE id=%s RETURNING balance""", (user["id"],))
        bal = int(cur.fetchone()["balance"])
        conn.commit()
    return {"balance": bal, "amount": 50}

# ---------- Админка: пользователи, баны, выговоры, роли, юаны, заявки ----------

@app.get("/api/admin/users")
def admin_users(admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT id, username, role, is_banned, warnings, total_markers,
                              balance, active_nick FROM profiles
                       ORDER BY created_at ASC LIMIT 500""")
        rows = cur.fetchall()
    return {"users": rows_to_json(rows)}

@app.post("/api/admin/ban")
def admin_ban(data: dict, admin=Depends(require_admin)):
    username = data.get("username")
    banned = bool(data.get("banned", True))
    if not username:
        raise HTTPException(400, "Нужен username")
    with get_conn() as conn, conn.cursor() as cur:
        if banned:
            cur.execute("UPDATE profiles SET is_banned=true WHERE lower(username)=%s",
                        (username.lower(),))
        else:
            cur.execute("""UPDATE profiles SET is_banned=false, warnings=0
                           WHERE lower(username)=%s""", (username.lower(),))
        conn.commit()
    return {"ok": True}

@app.post("/api/admin/unban")
def admin_unban(data: UsernameIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET is_banned=false, warnings=0
                       WHERE lower(username)=%s""", (data.username.lower(),))
        conn.commit()
    return {"ok": True}

def _warn_by_name(cur, username: str, reason: str, admin_name: str):
    cur.execute("""UPDATE profiles SET warnings = COALESCE(warnings,0) + 1
                   WHERE lower(username)=%s RETURNING warnings, is_banned""",
                (username.lower(),))
    row = cur.fetchone()
    if not row:
        return None
    cur.execute("""INSERT INTO reprimands (username, reason, issued_by)
                   VALUES (%s,%s,%s)""", (username, reason, admin_name))
    if int(row["warnings"]) >= 3 and not row["is_banned"]:
        cur.execute("""UPDATE profiles SET is_banned=true
                       WHERE lower(username)=%s""", (username.lower(),))
    return row

@app.post("/api/admin/warn")
def admin_warn(data: WarnIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        row = _warn_by_name(cur, data.username, data.reason, admin["username"])
        if not row:
            raise HTTPException(404, "Пользователь не найден")
        conn.commit()
    return {"ok": True, "warnings": int(row["warnings"]),
            "banned": int(row["warnings"]) >= 3}

@app.post("/api/admin/reprimand")
def admin_reprimand(data: ReprimandIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        row = _warn_by_name(cur, data.username, data.reason, admin["username"])
        if not row:
            raise HTTPException(404, "Пользователь не найден")
        conn.commit()
    return {"ok": True, "warnings": int(row["warnings"])}

@app.get("/api/admin/reprimands")
def admin_reprimands(username: Optional[str] = None, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        if username:
            cur.execute("""SELECT * FROM reprimands WHERE lower(username)=%s
                           ORDER BY created_at DESC LIMIT 100""", (username.lower(),))
        else:
            cur.execute("SELECT * FROM reprimands ORDER BY created_at DESC LIMIT 100")
        rows = cur.fetchall()
    return {"reprimands": rows_to_json(rows)}

@app.post("/api/admin/coins")
def admin_coins(data: CoinsIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET balance = COALESCE(balance,0) + %s
                       WHERE lower(username)=%s RETURNING balance""",
                    (data.amount, data.username.lower()))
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
        cur.execute("""UPDATE profiles SET role=%s, is_approved=%s
                       WHERE lower(username)=%s""",
                    (role, role in ADMIN_ROLES, username.lower()))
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

@app.post("/api/admin/delete-all-markers")
def admin_delete_all(admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM vinera_markers")
        conn.commit()
    return {"ok": True}

@app.get("/api/admin/requests")
def admin_requests(admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT id, username, message, city, status, created_at
                       FROM vinera_requests WHERE status='pending'
                       ORDER BY created_at DESC LIMIT 200""")
        rows = cur.fetchall()
    return {"requests": rows_to_json(rows)}

@app.post("/api/admin/handle-request")
def handle_request(data: dict, admin=Depends(require_admin)):
    req_id = (data or {}).get("id")
    approve = bool((data or {}).get("approve", False))
    if req_id is None:
        raise HTTPException(400, "Нужен id заявки")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT username FROM vinera_requests WHERE id=%s", (req_id,))
        req = cur.fetchone()
        if not req:
            raise HTTPException(404, "Заявка не найдена")
        cur.execute("UPDATE vinera_requests SET status=%s WHERE id=%s",
                    ("approved" if approve else "denied", req_id))
        if approve:
            cur.execute("""UPDATE profiles SET is_approved=true
                           WHERE lower(username)=%s""", (req["username"].lower(),))
        conn.commit()
    return {"ok": True}

# ---------- Профиль другого пользователя (поиск по нику) ----------

@app.get("/api/profile/{username}")
def profile_by_name(username: str, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT username, role, is_banned, warnings,
                              total_markers, balance, active_nick
                       FROM profiles WHERE lower(username)=%s""", (username.lower(),))
        row = cur.fetchone()
    if not row:
        raise HTTPException(404, "Пользователь не найден")
    return {"profile": row_to_json(row)}

# ---------- Парсер Telegram-каналов ----------

@app.post("/api/parser/marker")
def parser_marker(data: ParserMarkerIn, x_parser_token: str = Header(default="")):
    if x_parser_token != PARSER_TOKEN:
        raise HTTPException(401, "Неверный токен парсера")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO vinera_markers (type, lat, lng, city, author, origin, dest, bearing)
                       VALUES (%s,%s,%s,%s,'парсер',%s,%s,%s) RETURNING id""",
                    (data.type, data.lat, data.lng, data.city,
                     data.origin, data.dest, data.bearing))
        mid = cur.fetchone()["id"]
        conn.commit()
    return {"ok": True, "id": mid}
