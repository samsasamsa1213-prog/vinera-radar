# -*- coding: utf-8 -*-
"""
Vinera Radar Server — точная пара к api.js (адаптеру Supabase).
Запуск:
  DATABASE_URL="postgresql://vinera:ПАРОЛЬ@localhost:5432/vinera_db" nohup ./venv/bin/uvicorn server:app --host 0.0.0.0 --port 8000 > server.log 2>&1 &
"""
import os, json, uuid, hashlib, secrets
import datetime as dt
from typing import Optional, Any

import psycopg2
import psycopg2.extras
from pydantic import BaseModel

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://vinera:Pumapuma1213@localhost:5432/vinera_db")
FIRST_ADMIN = os.environ.get("FIRST_ADMIN", "vineraq")     # логин Vineraq автоматически становится админом
PARSER_TOKEN = os.environ.get("PARSER_TOKEN", "vinera-parser-2026-token")  # токен для Telegram-парсера
ADMIN_ROLES = {"admin", "moderator"}
GIFT_AMOUNT = 50

SHOP_PRICES = {"nick_rare": 100, "nick_gold": 300, "role_operator": 50, "role_legend": 200, "role_sponsor": 500}
TASKS = {"task_m5": 50, "task_m10": 100, "task_m15": 150, "task_m20": 200, "task_m25": 250,
         "task_m30": 300, "task_m40": 400, "task_m50": 500, "task_m60": 600, "task_m70": 700,
         "task_m80": 800, "task_m90": 900, "task_m100": 1000}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = FastAPI(title="Vinera Radar Server")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])

def get_conn():
    return psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)

# ---------- Схема (создаётся и дополняется при старте) ----------

@app.on_event("startup")
def startup():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS profiles (
                id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
                username text UNIQUE NOT NULL, password_hash text,
                role text DEFAULT 'user', is_banned boolean DEFAULT false,
                warnings int DEFAULT 0, total_markers int DEFAULT 0,
                balance bigint DEFAULT 0, active_nick text,
                inventory jsonb DEFAULT '[]'::jsonb,
                is_approved boolean DEFAULT false,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vinera_markers (
                id bigserial PRIMARY KEY, type text, lat double precision, lng double precision,
                city text, author text, origin text, dest text, bearing text,
                created_at timestamptz DEFAULT now()
            )""")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS vinera_requests (
                id bigserial PRIMARY KEY, username text, message text, city text,
                status text DEFAULT 'pending', created_at timestamptz DEFAULT now()
            )""")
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
        for col, typ in [("is_approved", "boolean DEFAULT false"),
                         ("inventory", "jsonb DEFAULT '[]'::jsonb")]:
            cur.execute(f"ALTER TABLE profiles ADD COLUMN IF NOT EXISTS {col} {typ}")
        for col, typ in [("city", "text"), ("status", "text DEFAULT 'pending'")]:
            cur.execute(f"ALTER TABLE vinera_requests ADD COLUMN IF NOT EXISTS {col} {typ}")
        for col, typ in [("origin", "text"), ("dest", "text"), ("bearing", "text")]:
            cur.execute(f"ALTER TABLE vinera_markers ADD COLUMN IF NOT EXISTS {col} {typ}")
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

def jsonable(v):
    if isinstance(v, (dt.datetime, dt.date)): return v.isoformat()
    if isinstance(v, uuid.UUID): return str(v)
    return v

def row_json(r):
    if not r: return None
    return {k: jsonable(v) for k, v in r.items()}

def rows_json(rows):
    return [row_json(r) for r in rows or []]

def pub_profile(u):
    keys = ("id", "username", "role", "is_banned", "warnings", "total_markers",
            "balance", "active_nick", "inventory", "is_approved")
    out = {}
    for k in keys:
        v = u.get(k)
        if k == "inventory" and isinstance(v, str):
            try: v = json.loads(v)
            except Exception: v = []
        if k == "balance" and v is not None: v = int(v)
        out[k] = v
    return out

def current_user(authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    if not token:
        raise HTTPException(401, "Нет сессии")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""SELECT p.* FROM sessions s JOIN profiles p ON p.id::text = s.user_id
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

# ---------- Модели ----------

class AuthIn(BaseModel):
    username: str
    password: str
    captcha: Optional[str] = None

class NickIn(BaseModel):
    active_nick: Optional[str] = None

class ItemIn(BaseModel):
    p_item_id: Optional[str] = None

class NickItemIn(BaseModel):
    p_item_id: Optional[str] = None

class TaskClaimIn(BaseModel):
    p_task_id: str

class MarkerIn(BaseModel):
    type: str
    lat: float
    lng: float
    city: Optional[str] = None
    author: Optional[str] = None
    origin: Optional[str] = None
    dest: Optional[str] = None
    bearing: Optional[str] = None

class RequestIn(BaseModel):
    username: Optional[str] = None
    city: Optional[str] = None
    message: Optional[str] = None

class ApproveIn(BaseModel):
    approve: bool = False

class BanIn(BaseModel):
    banned: bool = True

class CoinsIn(BaseModel):
    p_username: str
    p_amount: int

class RoleIn(BaseModel):
    p_username: str
    p_role: str

class ParserMarkerIn(MarkerIn):
    pass

# ---------- Статика ----------

@app.get("/api/health")
def health():
    return {"status": "ok"}

@app.get("/api.js")
def api_js():
    return FileResponse(os.path.join(BASE_DIR, "api.js"), media_type="application/javascript")

@app.get("/")
def index():
    path = os.path.join(BASE_DIR, "index.html")
    if os.path.exists(path):
        return FileResponse(path)
    return {"status": "ok", "hint": "положите index.html рядом с server.py"}

# ---------- Авторизация ----------

def _new_session(cur, user_id):
    token = secrets.token_hex(32)
    cur.execute("INSERT INTO sessions (token, user_id) VALUES (%s,%s)", (token, str(user_id)))
    return token

@app.post("/api/register")
def register(data: AuthIn):
    username = (data.username or "").strip()
    if not username or not data.password:
        raise HTTPException(400, "Заполните логин и пароль")
    if len(username) > 32:
        raise HTTPException(400, "Логин слишком длинный")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT id FROM profiles WHERE lower(username)=%s", (username.lower(),))
        if cur.fetchone():
            raise HTTPException(400, "Такой логин уже занят")
        cur.execute("SELECT count(*) AS c FROM profiles WHERE lower(role) IN ('admin','moderator')")
        no_admin_yet = int(cur.fetchone()["c"]) == 0
        role = "admin" if (no_admin_yet and username.lower() == FIRST_ADMIN.lower()) else "user"
        approved = role == "admin"
        uid = str(uuid.uuid4())
        cur.execute("""INSERT INTO profiles (id, username, password_hash, role, is_approved)
                       VALUES (%s,%s,%s,%s,%s)""",
                    (uid, username, hash_password(data.password), role, approved))
        token = _new_session(cur, uid)
        conn.commit()
    return {"token": token, "profile": {"id": uid, "username": username, "role": role}}

@app.post("/api/login")
def login(data: AuthIn):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM profiles WHERE lower(username)=%s", ((data.username or "").strip().lower(),))
        user = cur.fetchone()
        if not user or not check_password(data.password, user.get("password_hash") or ""):
            raise HTTPException(401, "Неверный логин или пароль")
        if user.get("is_banned"):
            raise HTTPException(403, "Ваш аккаунт заблокирован")
        token = _new_session(cur, user["id"])
        conn.commit()
    return {"token": token, "profile": pub_profile(user)}

@app.post("/api/logout")
def logout(authorization: str = Header(default="")):
    token = authorization.replace("Bearer ", "").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE token=%s", (token,))
        conn.commit()
    return {"ok": True}

@app.get("/api/me")
def me(user=Depends(current_user)):
    return {"profile": pub_profile(user)}

@app.patch("/api/me")
def update_me(data: NickIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("UPDATE profiles SET active_nick=%s WHERE id=%s", (data.active_nick, user["id"]))
        conn.commit()
    return {"ok": True}

# ---------- Метки ----------

@app.get("/api/markers")
def list_markers(limit: int = 500):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM vinera_markers ORDER BY created_at DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
    return {"markers": rows_json(rows)}

@app.post("/api/markers")
def create_marker(data: MarkerIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO vinera_markers (type, lat, lng, city, author, origin, dest, bearing)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
                    (data.type, data.lat, data.lng, data.city, user["username"],
                     data.origin, data.dest, data.bearing))
        row = cur.fetchone()
        cur.execute("UPDATE profiles SET total_markers = COALESCE(total_markers,0)+1 WHERE id=%s", (user["id"],))
        conn.commit()
    return {"marker": row_json(row)}

@app.delete("/api/markers/{marker_id}")
def delete_marker(marker_id: int, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT author FROM vinera_markers WHERE id=%s", (marker_id,))
        m = cur.fetchone()
        if not m:
            raise HTTPException(404, "Метка не найдена")
        is_admin = (user.get("role") or "").lower() in ADMIN_ROLES
        if m["author"] != user["username"] and not is_admin:
            raise HTTPException(403, "Можно удалять только свои метки")
        cur.execute("DELETE FROM vinera_markers WHERE id=%s", (marker_id,))
        conn.commit()
    return {"ok": True}

@app.delete("/api/markers/all")
def delete_all_markers(admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM vinera_markers")
        deleted = cur.rowcount
        conn.commit()
    return {"ok": True, "deleted": deleted}

# ---------- Заявки ----------

@app.get("/api/requests")
def list_requests(mine: Optional[int] = None, admin=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        if mine:
            cur.execute("""SELECT id, username, city, status, created_at FROM vinera_requests
                           WHERE lower(username)=%s ORDER BY created_at DESC LIMIT 20""",
                        (admin["username"].lower(),))
        else:
            if (admin.get("role") or "").lower() not in ADMIN_ROLES:
                raise HTTPException(403, "Недостаточно прав")
            cur.execute("""SELECT id, username, city, status, created_at FROM vinera_requests
                           ORDER BY created_at DESC LIMIT 200""")
        rows = cur.fetchall()
    return {"requests": rows_json(rows)}

@app.post("/api/requests")
def create_request(data: RequestIn, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO vinera_requests (username, city, message) VALUES (%s,%s,%s)",
                    (user["username"], data.city or None, data.message or None))
        rid = cur.fetchone()["id"] if False else None
        cur.execute("""SELECT id, username, city, status, created_at FROM vinera_requests
                       WHERE username=%s ORDER BY created_at DESC LIMIT 1""", (user["username"],))
        row = cur.fetchone()
        conn.commit()
    return {"request": row_json(row)}

@app.post("/api/requests/{request_id}")
def handle_request(request_id: int, data: ApproveIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT username FROM vinera_requests WHERE id=%s", (request_id,))
        req = cur.fetchone()
        if not req:
            raise HTTPException(404, "Заявка не найдена")
        cur.execute("UPDATE vinera_requests SET status=%s WHERE id=%s",
                    ("approved" if data.approve else "denied", request_id))
        if data.approve:
            cur.execute("UPDATE profiles SET is_approved=true WHERE lower(username)=%s",
                        (req["username"].lower(),))
        conn.commit()
    return {"ok": True}

# ---------- Задания и подарок ----------

@app.get("/api/tasks")
def tasks(user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT task_id FROM user_tasks WHERE user_id=%s", (str(user["id"]),))
        claimed = [{"task_id": r["task_id"]} for r in cur.fetchall()]
    return {"claimed": claimed}

@app.post("/api/tasks/claim")
def claim_task(data: TaskClaimIn, user=Depends(current_user)):
    reward = TASKS.get(data.p_task_id)
    if reward is None:
        raise HTTPException(404, "Задание не найдено")
    need = int(data.p_task_id.replace("task_m", "") or "0")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT total_markers FROM profiles WHERE id=%s", (user["id"],))
        done = int((cur.fetchone() or {}).get("total_markers") or 0)
        if done < need:
            raise HTTPException(400, "Ещё не выполнено")
        cur.execute("SELECT 1 FROM user_tasks WHERE user_id=%s AND task_id=%s", (str(user["id"]), data.p_task_id))
        if cur.fetchone():
            raise HTTPException(400, "Уже получено")
        cur.execute("INSERT INTO user_tasks (user_id, task_id) VALUES (%s,%s)", (str(user["id"]), data.p_task_id))
        cur.execute("UPDATE profiles SET balance = COALESCE(balance,0)+%s WHERE id=%s RETURNING balance",
                    (reward, user["id"]))
        bal = int(cur.fetchone()["balance"])
        conn.commit()
    return {"reward": reward, "balance": bal}

@app.post("/api/gift/claim")
def gift_claim(user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("INSERT INTO user_tasks (user_id, task_id) VALUES (%s,'gift') ON CONFLICT DO NOTHING",
                    (str(user["id"]),))
        if cur.rowcount == 0:
            raise HTTPException(400, "Подарок уже получен")
        cur.execute("UPDATE profiles SET balance = COALESCE(balance,0)+%s WHERE id=%s RETURNING balance",
                    (GIFT_AMOUNT, user["id"]))
        bal = int(cur.fetchone()["balance"])
        conn.commit()
    return {"amount": GIFT_AMOUNT, "balance": bal}

# ---------- Магазин и ник ----------

def _as_list(v):
    if isinstance(v, str):
        try: return json.loads(v)
        except Exception: return []
    return v if isinstance(v, list) else []

@app.post("/api/shop/buy")
def shop_buy(data: ItemIn, user=Depends(current_user)):
    item = data.p_item_id or ""
    price = SHOP_PRICES.get(item)
    if price is None:
        raise HTTPException(400, "Неизвестный товар")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT balance, inventory FROM profiles WHERE id=%s FOR UPDATE", (user["id"],))
        p = cur.fetchone()
        bal = int(p.get("balance") or 0)
        inv = _as_list(p.get("inventory"))
        if bal < price:
            raise HTTPException(400, "Недостаточно коинов")
        if item in inv:
            raise HTTPException(400, "Уже куплено")
        inv.append(item)
        cur.execute("UPDATE profiles SET balance=%s, inventory=%s::jsonb WHERE id=%s",
                    (bal - price, json.dumps(inv), user["id"]))
        conn.commit()
    return {"result": "ok", "balance": bal - price, "inventory": inv}

@app.post("/api/profile/nick")
def set_nick(data: NickItemIn, user=Depends(current_user)):
    nick = data.p_item_id
    if nick and nick not in SHOP_PRICES:
        raise HTTPException(400, "Неизвестный товар")
    with get_conn() as conn, conn.cursor() as cur:
        if nick:
            cur.execute("SELECT inventory FROM profiles WHERE id=%s", (user["id"],))
            inv = _as_list(cur.fetchone().get("inventory"))
            if nick not in inv:
                raise HTTPException(400, "Товар не куплен")
        cur.execute("UPDATE profiles SET active_nick=%s WHERE id=%s", (nick, user["id"]))
        conn.commit()
    return {"ok": True, "result": "ok"}

# ---------- Пользователи, админка ----------

@app.get("/api/users")
def users(username: Optional[str] = None, user=Depends(current_user)):
    with get_conn() as conn, conn.cursor() as cur:
        if username:
            cur.execute("""SELECT id, username, role, is_banned, warnings, total_markers,
                                  balance, active_nick, is_approved
                           FROM profiles WHERE lower(username)=%s""", (username.lower(),))
            rows = cur.fetchall()
            if not rows:
                raise HTTPException(404, "Профиль не найден")
        else:
            if (user.get("role") or "").lower() not in ADMIN_ROLES:
                raise HTTPException(403, "Недостаточно прав")
            cur.execute("""SELECT id, username, role, is_banned, warnings, total_markers,
                                  balance, active_nick, is_approved
                           FROM profiles ORDER BY created_at ASC LIMIT 500""")
            rows = cur.fetchall()
    return {"users": rows_json(rows)}

@app.post("/api/users/{user_id}/ban")
def ban_user(user_id: str, data: BanIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        if data.banned:
            cur.execute("UPDATE profiles SET is_banned=true WHERE id::text=%s", (user_id,))
        else:
            cur.execute("UPDATE profiles SET is_banned=false, warnings=0 WHERE id::text=%s", (user_id,))
        conn.commit()
    return {"ok": True}

@app.post("/api/users/{user_id}/warn")
def warn_user(user_id: str, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET warnings = COALESCE(warnings,0)+1
                       WHERE id::text=%s RETURNING warnings, username""", (user_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Пользователь не найден")
        if int(row["warnings"]) >= 3:
            cur.execute("UPDATE profiles SET is_banned=true WHERE id::text=%s", (user_id,))
        conn.commit()
    return {"warnings": int(row["warnings"])}

@app.post("/api/users/coins")
def give_coins(data: CoinsIn, admin=Depends(require_admin)):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET balance = COALESCE(balance,0)+%s
                       WHERE lower(username)=%s RETURNING balance""",
                    (data.p_amount, data.p_username.lower()))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "Пользователь не найден")
        conn.commit()
    return {"ok": True, "balance": int(row["balance"])}

@app.post("/api/users/role")
def set_role(data: RoleIn, admin=Depends(require_admin)):
    if data.p_role not in ("user", "moderator", "admin"):
        raise HTTPException(400, "Неизвестная роль")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""UPDATE profiles SET role=%s, is_approved=%s
                       WHERE lower(username)=%s""",
                    (data.p_role, data.p_role in ADMIN_ROLES, data.p_username.lower()))
        conn.commit()
    return {"ok": True}

# ---------- Парсер Telegram-каналов ----------

@app.post("/api/parser/marker")
def parser_marker(data: ParserMarkerIn, x_parser_token: str = Header(default="")):
    if x_parser_token != PARSER_TOKEN:
        raise HTTPException(401, "Неверный токен парсера")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("""INSERT INTO vinera_markers (type, lat, lng, city, author, origin, dest, bearing)
                       VALUES (%s,%s,%s,%s,'парсер',%s,%s,%s) RETURNING id""",
                    (data.type, data.lat, data.lng, data.city, data.origin, data.dest, data.bearing))
        mid = cur.fetchone()["id"]
        conn.commit()
    return {"ok": True, "id": mid}
