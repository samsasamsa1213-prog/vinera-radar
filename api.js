#!/usr/bin/env python3
# server.py — Vinera Radar: сервер + API + раздача статики
import os, json, time, uuid, sqlite3, threading, urllib.request, urllib.parse
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from hashlib import pbkdf2_hmac
import secrets

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vinera.db')
TURNSTILE_SECRET = os.environ.get('TURNSTILE_SECRET', '')  # export TURNSTILE_SECRET="..."
ADMIN_USERNAME = 'Vineraq'
GIFT_AMOUNT = 50
RATE_LIMIT_MS = 30 * 1000
RATE_LIMIT_MAX = 2
PRICE_CATALOG = {'nick_rare':100,'nick_gold':300,'role_operator':50,'role_legend':200,'role_sponsor':500}
TASKS = {f'task_{n}': n for n in [5,10,15,20,25,30,40,50,60,70,80,90,100]}
TASK_REWARDS = {f'task_{n}': r for n,r in [(5,50),(10,100),(15,150),(20,200),(25,250),(30,300),(40,400),(50,500),(60,600),(70,700),(80,800),(90,900),(100,1000)]}
TOKEN_TTL = 30*24*3600

_lock = threading.Lock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row

def init_db():
    c = _conn.cursor()
    c.executescript('''
    CREATE TABLE IF NOT EXISTS profiles(
      id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, salt TEXT NOT NULL,
      role TEXT DEFAULT 'user', is_approved INTEGER DEFAULT 0, is_banned INTEGER DEFAULT 0,
      warnings INTEGER DEFAULT 0, total_markers INTEGER DEFAULT 0, balance INTEGER DEFAULT 0,
      inventory TEXT DEFAULT '[]', active_nick TEXT, gift_claimed INTEGER DEFAULT 0, created_at REAL
    );
    CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id TEXT, created_at REAL);
    CREATE TABLE IF NOT EXISTS vinera_markers(
      id TEXT PRIMARY KEY, type TEXT, lat REAL, lng REAL, city TEXT, author TEXT,
      origin TEXT, dest TEXT, bearing REAL, created_at REAL
    );
    CREATE TABLE IF NOT EXISTS vinera_requests(
      id TEXT PRIMARY KEY, username TEXT, city TEXT, status TEXT DEFAULT 'pending', created_at REAL
    );
    CREATE TABLE IF NOT EXISTS user_tasks(id TEXT PRIMARY KEY, user_id TEXT, task_id TEXT, created_at REAL);
    ''')
    _conn.commit()

init_db()

def now_ms(): return time.time()*1000
def iso_ms(t): 
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t/1000)) + '.%03dZ' % (int(t)%1000)

def hash_pass(pw, salt): return pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 200_000).hex()

def db(query, params=(), fetch=None):
    with _lock:
        c = _conn.execute(query, params)
        if fetch == 'one': return c.fetchone()
        if fetch == 'all': return c.fetchall()
        _conn.commit()
        return None

def profile_json(r):
    if not r: return None
    return {'id':r['id'],'username':r['username'],'role':r['role'],
            'is_approved':bool(r['is_approved']),'is_banned':bool(r['is_banned']),
            'warnings':r['warnings'],'total_markers':r['total_markers'],
            'balance':r['balance'],'inventory':json.loads(r['inventory'] or '[]'),
            'active_nick':r['active_nick']}

def user_by_token(auth_header):
    if not auth_header or not auth_header.startswith('Bearer '): return None
    tok = auth_header[7:].strip()
    t = db('SELECT user_id, created_at FROM tokens WHERE token=?', (tok,), fetch='one')
    if not t or now_ms() - t['created_at'] > TOKEN_TTL*1000: return None
    return db('SELECT * FROM profiles WHERE id=?', (t['user_id'],), fetch='one')

def verify_captcha(token, ip):
    if not TURNSTILE_SECRET: return True  # пока секрет не задан — капчу пропускаем
    if not token: return False
    try:
        data = urllib.parse.urlencode({'secret':TURNSTILE_SECRET,'response':token,'remoteip':ip or ''}).encode()
        req = urllib.request.Request('https://challenges.cloudflare.com/turnstile/v0/siteverify', data=data)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return bool(json.loads(resp.read()).get('success'))
    except Exception:
        return False

def issue_token(user_id):
    tok = secrets.token_hex(32)
    db('INSERT INTO tokens(token,user_id,created_at) VALUES(?,?,?)', (tok, user_id, now_ms()))
    return tok

def profile_by(**kw):
    key, val = next(iter(kw.items()))
    return db('SELECT * FROM profiles WHERE %s=?' % key, (val,), fetch='one')

class Handler(SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def ip(self): return self.client_address[0]

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
            return json.loads(self.rfile.read(n)) if n else {}
        except Exception: return {}

    def _me(self):
        return user_by_token(self.headers.get('Authorization'))

    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        path = p.path
        q = urllib.parse.parse_qs(p.query)
        if path == '/api/me':
            u = self._me()
            if not u or u['is_banned']: return self._json({'error':'Не авторизован'}, 401)
            return self._json({'profile':profile_json(u)})
        if path == '/api/markers':
            cutoff = now_ms() - 24*3600*1000
            rows = db('SELECT * FROM vinera_markers WHERE created_at>=? ORDER BY created_at DESC LIMIT 500', (cutoff,), fetch='all')
            return self._json({'markers':[dict(r) for r in rows]})
        if path == '/api/users':
            u = self._me()
            if not u or u['is_banned']: return self._json({'error':'Не авторизован'}, 401)
            if q.get('username'):
                r = profile_by(username=q['username'][0].lower())
                users = [profile_json(r)] if r else []
            else:
                rows = db('SELECT * FROM profiles ORDER BY username', fetch='all')
                users = [profile_json(r) for r in rows]
            return self._json({'users':users})
        if path == '/api/requests':
            u = self._me()
            if not u or u['is_banned']: return self._json({'error':'Не авторизован'}, 401)
            if q.get('mine'):
                rows = db('SELECT * FROM vinera_requests WHERE username=? ORDER BY created_at DESC LIMIT 1', (u['username'],), fetch='all')
            else:
                rows = db("SELECT * FROM vinera_requests WHERE status='pending' ORDER BY created_at DESC", fetch='all')
            out = [{'id':r['id'],'username':r['username'],'city':r['city'],'status':r['status'],
                    'created_at':iso_ms(r['created_at'])} for r in rows]
            return self._json({'requests':out})
        if path == '/api/tasks':
            u = self._me()
            if not u or u['is_banned']: return self._json({'error':'Не авторизован'}, 401)
            rows = db('SELECT task_id FROM user_tasks WHERE user_id=?', (u['id'],), fetch='all')
            return self._json({'claimed':[{'task_id':r['task_id']} for r in rows]})
        return SimpleHTTPRequestHandler.do_GET(self)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        body = self._body()

        if path == '/api/register':
            username = str(body.get('username','')).strip().lower()
            password = str(body.get('password',''))
            if not username or not password: return self._json({'error':'Введите логин и пароль'}, 400)
            if len(password) < 4: return self._json({'error':'Пароль от 4 символов'}, 400)
            if not verify_captcha(body.get('captcha'), self.ip()): return self._json({'error':'Капча не пройдена'}, 403)
            if profile_by(username=username): return self._json({'error':'Логин занят'}, 409)
            salt = secrets.token_hex(16)
            is_admin = 1 if username == ADMIN_USERNAME else 0
            uid = str(uuid.uuid4())
            db('INSERT INTO profiles(id,username,pass_hash,salt,role,is_approved,created_at) VALUES(?,?,?,?,?,?,?)',
               (uid, username, hash_pass(password, salt), salt, 'admin' if is_admin else 'user', is_admin, now_ms()))
            if not is_admin:  # первый зарегистрированный пользователь тоже становится админом
                if db('SELECT COUNT(*) c FROM profiles', fetch='one')['c'] <= 1:
                    db("UPDATE profiles SET role='admin', is_approved=1 WHERE id=?", (uid,))
                    is_admin = 1
            return self._json({'token':issue_token(uid),'profile':profile_by(id=uid) and profile_json(profile_by(id=uid))})

        if path == '/api/login':
            username = str(body.get('username','')).strip().lower()
            u = profile_by(username=username)
            if not u: return self._json({'error':'Неверный логин или пароль'}, 401)
            if hash_pass(str(body.get('password','')), u['salt']) != u['pass_hash']:
                return self._json({'error':'Неверный логин или пароль'}, 401)
            if u['is_banned']: return self._json({'error':'Аккаунт заблокирован'}, 403)
            if not verify_captcha(body.get('captcha'), self.ip()): return self._json({'error':'Капча не пройдена'}, 403)
            return self._json({'token':issue_token(u['id']),'profile':profile_json(u)})

        u = self._me()
        if not u or u['is_banned']: return self._json({'error':'Не авторизован'}, 401)

        if path == '/api/markers':
            if not u['is_approved'] and u['role'] not in ('admin','moderator'):
                return self._json({'error':'Заявка на доступ не одобрена'}, 403)
            cutoff = now_ms() - RATE_LIMIT_MS
            cnt = db('SELECT COUNT(*) c FROM vinera_markers WHERE author=? AND created_at>=?', (u['username'], cutoff), fetch='one')['c']
            if cnt >= RATE_LIMIT_MAX: return self._json({'error':'Слишком часто, подождите'}, 429)
            m = {'id':str(uuid.uuid4()),'type':str(body.get('type',''))[:32],
                 'lat':float(body.get('lat',0)),'lng':float(body.get('lng',0)),
                 'city':str(body.get('city',''))[:128],'author':u['username'],
                 'origin':str(body.get('origin','') or '')[:128],
                 'dest':str(body.get('dest','') or '')[:128],
                 'bearing':float(body.get('bearing') or 0) if body.get('bearing') is not None else None,
                 'created_at':now_ms()}
            db('INSERT INTO vinera_markers(id,type,lat,lng,city,author,origin,dest,bearing,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
               (m['id'],m['type'],m['lat'],m['lng'],m['city'],m['author'],m['origin'],m['dest'],m['bearing'],m['created_at']))
            db('UPDATE profiles SET total_markers=total_markers+1 WHERE id=?', (u['id'],))
            m['created_at'] = iso_ms(m['created_at'])
            return self._json({'marker':m})

        if path == '/api/requests':
            city = str(body.get('city','')).strip()[:128]
            if not city: return self._json({'error':'Укажите город'}, 400)
            rid = str(uuid.uuid4())
            db('INSERT INTO vinera_requests(id,username,city,status,created_at) VALUES(?,?,?,?,?)', (rid, u['username'], city, 'pending', now_ms()))
            return self._json({'request':{'id':rid,'username':u['username'],'city':city,'status':'pending'}})

        if path == '/api/tasks/claim':
            tid = str(body.get('p_task_id',''))
            if tid not in TASKS: return self._json({'error':'Неизвестное задание'}, 400)
            if db('SELECT id FROM user_tasks WHERE user_id=? AND task_id=?', (u['id'], tid), fetch='one'):
                return self._json({'error':'already'}, 409)
            if u['total_markers'] < TASKS[tid]: return self._json({'error':'not_done'}, 400)
            reward = TASK_REWARDS[tid]
            db('INSERT INTO user_tasks(id,user_id,task_id,created_at) VALUES(?,?,?,?)', (str(uuid.uuid4()), u['id'], tid, now_ms()))
            db('UPDATE profiles SET balance=balance+? WHERE id=?', (reward, u['id']))
            return self._json({'reward':reward})

        if path == '/api/shop/buy':
            item = str(body.get('p_item_id',''))
            if item not in PRICE_CATALOG: return self._json({'result':'unknown'})
            inv = json.loads(u['inventory'] or '[]')
            if item in inv: return self._json({'result':'owned'})
            price = PRICE_CATALOG[item]
            if u['balance'] < price: return self._json({'result':'low'})
            inv.append(item)
            db('UPDATE profiles SET balance=balance-?, inventory=? WHERE id=?', (price, json.dumps(inv), u['id']))
            return self._json({'result':'ok'})

        if path == '/api/profile/nick':
            item = body.get('p_item_id')
            if item is None:
                db('UPDATE profiles SET active_nick=NULL WHERE id=?', (u['id'],))
                return self._json({'result':'ok'})
            if item not in ('nick_rare','nick_gold'): return self._json({'error':'unknown'}, 400)
            inv = json.loads(u['inventory'] or '[]')
            if item not in inv: return self._json({'error':'Не куплено'}, 403)
            db('UPDATE profiles SET active_nick=? WHERE id=?', (item, u['id']))
            return self._json({'result':'ok'})

        if path == '/api/gift/claim':
            if u['gift_claimed']: return self._json({'error':'Подарок уже получен'}, 409)
            db('UPDATE profiles SET gift_claimed=1, balance=balance+? WHERE id=?', (GIFT_AMOUNT, u['id']))
            return self._json({'amount':GIFT_AMOUNT})

        if path == '/api/users/coins' and u['role'] == 'admin':
            target = profile_by(username=str(body.get('p_username','')).lower())
            if not target: return self._json({'error':'Пользователь не найден'}, 404)
            amount = int(body.get('p_amount') or 0)
            if amount <= 0: return self._json({'error':'Неверная сумма'}, 400)
            db('UPDATE profiles SET balance=balance+? WHERE id=?', (amount, target['id']))
            return self._json({'result':'ok'})

        if path == '/api/users/role' and u['role'] == 'admin':
            target = profile_by(username=str(body.get('p_username','')).lower())
            if not target: return self._json({'error':'Пользователь не найден'}, 404)
            role = str(body.get('p_role','user'))
            if role not in ('user','moderator'): return self._json({'error':'Неверная роль'}, 400)
            db('UPDATE profiles SET role=? WHERE id=?', (role, target['id']))
            return self._json({'result':'ok'})

        m = __import__('re').match(r'^/api/requests/([^/]+)$', path)
        if m and u['role'] == 'admin':
            r = db('SELECT * FROM vinera_requests WHERE id=?', (m.group(1),), fetch='one')
            if not r: return self._json({'error':'Заявка не найдена'}, 404)
            approve = bool(body.get('approve'))
            db('UPDATE vinera_requests SET status=? WHERE id=?', ('approved' if approve else 'denied', r['id']))
            if approve:
                target = profile_by(username=r['username'])
                if target: db('UPDATE profiles SET is_approved=1 WHERE id=?', (target['id'],))
            return self._json({'result':'ok'})

        m = __import__('re').match(r'^/api/users/([^/]+)/(ban|warn)$', path)
        if m and u['role'] == 'admin':
            target = db('SELECT * FROM profiles WHERE id=?', (m.group(1),), fetch='one')
            if not target: return self._json({'error':'Пользователь не найден'}, 404)
            if target['username'] == ADMIN_USERNAME: return self._json({'error':'Владельца трогать нельзя'}, 403)
            if m.group(2) == 'ban':
                db('UPDATE profiles SET is_banned=? WHERE id=?', (1 if body.get('banned') else 0, target['id']))
                return self._json({'result':'ok'})
            w = target['warnings'] + 1
            db('UPDATE profiles SET warnings=?, is_banned=? WHERE id=?', (w, 1 if w >= 3 else 0, target['id']))
            return self._json({'warnings':w})

        return self._json({'error':'Не найдено'}, 404)

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        u = self._me()
        if not u or u['is_banned']: return self._json({'error':'Не авторизован'}, 401)
        m = __import__('re').match(r'^/api/markers/([^/]+)$', path)
        if m:
            if u['role'] not in ('admin','moderator'): return self._json({'error':'Нет прав'}, 403)
            db('DELETE FROM vinera_markers WHERE id=?', (m.group(1),))
            return self._json({'result':'ok'})
        if path == '/api/markers/all':
            if u['role'] != 'admin': return self._json({'error':'Нет прав'}, 403)
            db('DELETE FROM vinera_markers')
            return self._json({'result':'ok'})
        return self._json({'error':'Не найдено'}, 404)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8000))
    print('Vinera Radar server on port', port, flush=True)
    ThreadingHTTPServer(('0.0.0.0', port), Handler).serve_forever()
