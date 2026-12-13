import os, re, json, sqlite3, secrets, time, threading, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlencode
from flask import Flask, request, jsonify, Response
from werkzeug.security import generate_password_hash, check_password_hash

APP_TITLE = 'SCRAPY XITER | RESELLER PORTAL'
BASE = os.path.dirname(os.path.abspath(__file__))
def _pick_db_path():
    # Use DB_PATH if set. Otherwise the app folder; fall back to /tmp when the folder is read-only (e.g. Heroku).
    env = os.environ.get('DB_PATH')
    if env:
        return env
    local = os.path.join(BASE, 'portal.db')
    try:
        with open(local, 'a'):
            pass
        return local
    except OSError:
        return os.path.join('/tmp', 'portal.db')


DB_PATH = _pick_db_path()
BASE_CURRENCY = 'LKR'
FFG_BASE = 'https://ffglory.pro'
FFG_SHARED_KEY = os.environ.get('FFGLORY_SHARED_KEY', '22e15fc938aef0cf08bff1a4dd7a4aaa')
FFG_TIMEOUT = 8
TOKEN_SECONDS = 2 * 60 * 60
# Admin accounts come from the environment. Passwords are never stored in code.
ADMIN_SEEDS = [
    (os.environ.get('ADMIN1_USER', 'SCRAPY XITER'), os.environ.get('ADMIN1_PASS', '')),
    (os.environ.get('ADMIN2_USER', 'ShadowXcheatZz'), os.environ.get('ADMIN2_PASS', '')),
]
TABLES = ['users', 'currencies', 'region_defaults', 'reseller_prices', 'transactions', 'orders', 'activity']
SESSIONS = {}          # token -> {'name', 'exp'}
LOCK = threading.Lock()  # serializes purchases, wallet changes and restores

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024


class UpstreamError(Exception):
    pass


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, pass_hash TEXT NOT NULL, role TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 0, currency TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS currencies(code TEXT PRIMARY KEY, name TEXT, rate REAL NOT NULL);
CREATE TABLE IF NOT EXISTS region_defaults(region_id TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1, price REAL NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reseller_prices(user TEXT NOT NULL, region_id TEXT NOT NULL, enabled INTEGER NOT NULL,
    price REAL NOT NULL, PRIMARY KEY(user, region_id));
CREATE TABLE IF NOT EXISTS transactions(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, user TEXT, kind TEXT,
    amount REAL, actor TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, user TEXT, region_id TEXT, region_name TEXT, tier TEXT,
    clan_id TEXT, group_id TEXT, price REAL, status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, user TEXT, actor TEXT,
    group_id TEXT, action TEXT, detail TEXT);
"""


def now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def money(v):
    try:
        return round(float(v), 2)
    except (TypeError, ValueError):
        return 0.0


def body():
    return request.get_json(silent=True) or {}


def fail(msg, code=400):
    return jsonify({'error': msg}), code


def valid_id(s, maxlen=40):
    return bool(re.fullmatch(r'[A-Za-z0-9_-]{1,%d}' % maxlen, s or ''))


def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


@contextmanager
def tx():
    c = db()
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


def rate_for(c, code):
    if code:
        row = c.execute('SELECT code, rate FROM currencies WHERE code=?', (code,)).fetchone()
        if row:
            return row['code'], float(row['rate'])
    return BASE_CURRENCY, 1.0


def fmt(amount, code, rate):
    return f"{code} {money(amount * rate):,.2f}"


def record_tx(c, user, kind, amount, actor, note=''):
    c.execute('INSERT INTO transactions(created,user,kind,amount,actor,note) VALUES(?,?,?,?,?,?)',
              (now(), user, kind, money(amount), actor, note[:200]))


def log_activity(c, user, actor, group_id, action, detail=''):
    c.execute('INSERT INTO activity(created,user,actor,group_id,action,detail) VALUES(?,?,?,?,?,?)',
              (now(), user, actor, group_id, action, detail[:200]))


def seed_admins():
    with tx() as c:
        for name, pw in ADMIN_SEEDS:
            name = (name or '').strip()
            if not name or not pw:
                continue
            if os.environ.get('ADMIN_RESET') == '1':
                # One-time recovery: set ADMIN_RESET=1 to force the env password back, then remove it.
                if c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
                    c.execute("UPDATE users SET pass_hash=?, role='admin' WHERE name=?", (generate_password_hash(pw), name))
                    continue
            # Set the password only when the account is first created, so admins can change it later in the panel.
            if not c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
                c.execute("INSERT INTO users(name,pass_hash,role,balance,currency,created) VALUES(?,?,?,?,?,?)",
                          (name, generate_password_hash(pw), 'admin', 0, None, now()))
            else:
                c.execute("UPDATE users SET role='admin' WHERE name=?", (name,))


def init_db():
    c = db()
    c.executescript(SCHEMA)
    c.close()
    seed_admins()


init_db()


# ---------- auth ----------
def current_user():
    auth = request.headers.get('Authorization', '')
    tok = auth[7:] if auth.startswith('Bearer ') else ''
    s = SESSIONS.get(tok)
    if not s or s['exp'] < time.time():
        SESSIONS.pop(tok, None)
        return None
    s['exp'] = time.time() + TOKEN_SECONDS
    with tx() as c:
        row = c.execute('SELECT name,role,balance,currency FROM users WHERE name=?', (s['name'],)).fetchone()
    return dict(row) if row else None


def need(role=None):
    u = current_user()
    if not u:
        return None, (jsonify({'error': 'Please log in.'}), 401)
    if role == 'admin' and u['role'] != 'admin':
        return None, (jsonify({'error': 'Admins only.'}), 403)
    return u, None


@app.get('/')
def index():
    return Response(INDEX_HTML, mimetype='text/html')


@app.post('/api/login')
def login():
    d = body()
    name = str(d.get('username', '')).strip()[:60]
    pw = str(d.get('password', ''))[:200]
    with tx() as c:
        row = c.execute('SELECT name,pass_hash,role FROM users WHERE name=?', (name,)).fetchone()
    if not row or not check_password_hash(row['pass_hash'], pw):
        time.sleep(0.6)
        return fail('Wrong username or password.', 401)
    tok = secrets.token_urlsafe(32)
    SESSIONS[tok] = {'name': row['name'], 'exp': time.time() + TOKEN_SECONDS}
    return jsonify({'token': tok, 'user': {'name': row['name'], 'role': row['role']}})


@app.post('/api/logout')
def logout():
    auth = request.headers.get('Authorization', '')
    SESSIONS.pop(auth[7:] if auth.startswith('Bearer ') else '', None)
    return jsonify({'ok': True})


@app.get('/api/me')
def me():
    u, e = need()
    if e:
        return e
    with tx() as c:
        code, rate = rate_for(c, u['currency'])
    return jsonify({'name': u['name'], 'role': u['role'], 'currency': code,
                    'balance': money(u['balance']), 'balance_display': fmt(u['balance'], code, rate)})


@app.post('/api/password')
def change_password():
    u, e = need()
    if e:
        return e
    d = body()
    old, new = str(d.get('old', '')), str(d.get('new', ''))
    if len(new) < 6:
        return fail('New password must be at least 6 characters.')
    with tx() as c:
        row = c.execute('SELECT pass_hash FROM users WHERE name=?', (u['name'],)).fetchone()
        ok = row and check_password_hash(row['pass_hash'], old)
        if ok:
            c.execute('UPDATE users SET pass_hash=? WHERE name=?', (generate_password_hash(new), u['name']))
    if not ok:
        return fail('Current password is wrong.', 403)
    return jsonify({'ok': True})


# ---------- FFGlory upstream ----------
def ffg(method, path, payload=None):
    key = os.environ.get('FFGLORY_API_KEY', '').strip()
    if not key:
        raise UpstreamError('FFGlory API key is not set. Add FFGLORY_API_KEY to your environment and restart.')
    url = FFG_BASE + path + '?' + urlencode({'api_key': key})
    data = json.dumps(payload).encode('utf-8') if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        'x-api-key': FFG_SHARED_KEY,
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'ScrapyXiter-Portal/1.0',
    })
    try:
        with urllib.request.urlopen(req, timeout=FFG_TIMEOUT) as resp:
            raw = resp.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        text = exc.read(64 * 1024).decode('utf-8', 'replace')
        try:
            msg = json.loads(text).get('error')
        except Exception:
            msg = None
        raise UpstreamError(str(msg or f'FFGlory rejected the request (HTTP {exc.code}).')[:240])
    except OSError:  # covers URLError and timeouts
        raise UpstreamError('Could not reach FFGlory in time. Try again shortly.')
    if len(raw) > 1024 * 1024:
        raise UpstreamError('FFGlory returned an unexpectedly large response.')
    if not raw:
        return {}
    try:
        return json.loads(raw.decode('utf-8', 'replace'))
    except ValueError:
        raise UpstreamError('FFGlory returned an invalid response.')


def upstream_regions():
    pricing = ffg('GET', '/api/pricing')
    regs = pricing.get('regions', []) if isinstance(pricing, dict) else []
    return [r for r in regs if isinstance(r, dict)]


def sync_groups():
    remote = ffg('GET', '/api/client/my-groups')
    if not isinstance(remote, list):
        raise UpstreamError('Unexpected groups response from FFGlory.')
    status = {str(g.get('group_id')): str(g.get('status') or 'unknown')[:40]
              for g in remote if isinstance(g, dict) and g.get('group_id')}
    with tx() as c:
        for r in c.execute('SELECT id,group_id,status FROM orders').fetchall():
            if r['group_id'] in status:
                new = status[r['group_id']]
            elif r['status'] in ('deleted', 'stopped', 'offline'):
                continue
            else:
                new = 'offline'
            c.execute('UPDATE orders SET status=? WHERE id=?', (new, r['id']))
    return remote


def region_rows(c, regions, user_name=None):
    """Effective region settings. A reseller override wins over the default price list."""
    defaults = {r['region_id']: r for r in c.execute('SELECT * FROM region_defaults')}
    own = {}
    if user_name:
        own = {r['region_id']: r for r in c.execute('SELECT * FROM reseller_prices WHERE user=?', (user_name,))}
    out = []
    for r in regions:
        rid = str(r.get('id') or '')
        if not rid:
            continue
        d, o = defaults.get(rid), own.get(rid)
        base = o or d
        upstream_on = r.get('enabled', True) is not False
        out.append({
            'id': rid,
            'region_name': str(r.get('region_name') or rid),
            'region_code': str(r.get('region_code') or rid),
            'tier': str(r.get('tier') or 'basic').lower(),
            'enabled': bool(base and base['enabled']) and upstream_on,
            'upstream_enabled': upstream_on,
            'price': money(base['price']) if base else 0.0,
            'default_price': money(d['price']) if d else 0.0,
            'has_override': bool(o),
        })
    return out


# ---------- store and purchases ----------
@app.get('/api/store')
def store():
    u, e = need()
    if e:
        return e
    try:
        regions = upstream_regions()
    except UpstreamError as ex:
        return fail(str(ex), 502)
    with tx() as c:
        code, rate = rate_for(c, u['currency'])
        rows = region_rows(c, regions, u['name'])
    out = [{'id': x['id'], 'region_name': x['region_name'], 'tier': x['tier'], 'price': x['price'],
            'price_display': fmt(x['price'], code, rate)}
           for x in rows if x['enabled'] and x['price'] > 0]
    return jsonify({'regions': out, 'balance_display': fmt(u['balance'], code, rate)})


@app.post('/api/buy')
def buy():
    u, e = need()
    if e:
        return e
    d = body()
    region = str(d.get('region') or '').strip()
    clan = str(d.get('clan_id') or '').strip()
    rid = str(d.get('request_id') or '')[:80]
    if not valid_id(region) or not valid_id(clan) or not rid:
        return fail('Enter a valid region and clan ID.')
    with LOCK:
        with tx() as c:
            old = c.execute('SELECT * FROM orders WHERE id=?', (rid,)).fetchone()
        if old:
            if old['user'] != u['name']:
                return fail('Invalid request ID.', 409)
            return jsonify({'ok': True, 'group_id': old['group_id'], 'charged': old['price'], 'duplicate': True})
        try:
            regions = upstream_regions()
            with tx() as c:
                rows = region_rows(c, regions, u['name'])
                bal = c.execute('SELECT balance FROM users WHERE name=?', (u['name'],)).fetchone()['balance']
            reg = next((x for x in rows if x['id'] == region and x['enabled']), None)
            if not reg or reg['price'] <= 0:
                return fail('This region is not available for your account.')
            is_admin = u['role'] == 'admin'
            price = 0.0 if is_admin else reg['price']
            tier = reg['tier']
            field = 'premium_credits' if tier == 'premium' else 'basic_credits'
            acct = ffg('GET', '/api/auth/me')
            if int(acct.get(field) or 0) < 1:
                return fail(f'The {tier} credit pool is empty. Your wallet was not charged.', 409)
            if not is_admin and money(bal) < price:
                return fail('Insufficient wallet balance. Nothing was charged.')
            res = ffg('POST', '/api/client/auto-clan-group', {'region': region, 'clan_id': clan})
        except UpstreamError as ex:
            return fail(str(ex), 502)
        if not isinstance(res, dict) or res.get('success') is not True or not res.get('group_id'):
            return fail('FFGlory did not confirm the launch. Your wallet was not charged.', 502)
        group = str(res['group_id'])[:120]
        try:
            with tx() as c:
                if price > 0:
                    cur = c.execute('UPDATE users SET balance=balance-? WHERE name=? AND balance>=?',
                                    (price, u['name'], price))
                    if cur.rowcount != 1:
                        raise RuntimeError('Wallet changed during purchase. Send admin this group ID: ' + group)
                    record_tx(c, u['name'], 'purchase', -price, u['name'],
                              f"{reg['region_name']} · clan {clan} · group {group}")
                c.execute('INSERT INTO orders(id,user,region_id,region_name,tier,clan_id,group_id,price,status,created) '
                          'VALUES(?,?,?,?,?,?,?,?,?,?)',
                          (rid, u['name'], region, reg['region_name'], tier, clan, group, price, 'running', now()))
                log_activity(c, u['name'], u['name'], group, 'launch', f"Launched {reg['region_name']} · clan {clan}")
                new_bal = c.execute('SELECT balance FROM users WHERE name=?', (u['name'],)).fetchone()['balance']
        except RuntimeError as ex:
            return fail(str(ex), 409)
        except sqlite3.Error:
            return fail('The group was launched but could not be recorded. Send admin this group ID: ' + group, 500)
    return jsonify({'ok': True, 'group_id': group, 'charged': price, 'balance': money(new_bal)})


# ---------- groups ----------
@app.get('/api/orders')
def orders():
    u, e = need()
    if e:
        return e
    try:
        sync_groups()
    except UpstreamError:
        pass  # still show the local list if FFGlory is slow
    with tx() as c:
        if u['role'] == 'admin':
            rows = c.execute('SELECT * FROM orders ORDER BY created DESC LIMIT 500').fetchall()
        else:
            rows = c.execute('SELECT * FROM orders WHERE user=? ORDER BY created DESC LIMIT 300', (u['name'],)).fetchall()
    return jsonify({'orders': [dict(r) for r in rows]})


GROUP_ACTIONS = ('restart', 'stop', 'delete', 'get-glory', 'get-clan-info')
STATUS_AFTER = {'restart': 'running', 'stop': 'stopped', 'delete': 'deleted'}


@app.post('/api/group-action')
def group_action():
    u, e = need()
    if e:
        return e
    d = body()
    action = str(d.get('action') or '').strip()
    gid = str(d.get('group_id') or '').strip()
    if action not in GROUP_ACTIONS or not valid_id(gid, 100):
        return fail('Invalid group action.')
    with tx() as c:
        owner = c.execute('SELECT user FROM orders WHERE group_id=? LIMIT 1', (gid,)).fetchone()
    if u['role'] != 'admin' and (not owner or owner['user'] != u['name']):
        return fail('That group does not belong to your account.', 403)
    try:
        result = ffg('POST', '/api/client/group-action', {'action': action, 'group_id': gid})
    except UpstreamError as ex:
        return fail(str(ex), 502)
    with tx() as c:
        if action in STATUS_AFTER:
            c.execute('UPDATE orders SET status=? WHERE group_id=?', (STATUS_AFTER[action], gid))
        log_activity(c, owner['user'] if owner else 'admin', u['name'], gid, action,
                     'Group action by ' + u['name'])
    return jsonify(result)


# ---------- admin: overview, coupons, region prices ----------
@app.get('/api/admin/overview')
def admin_overview():
    u, e = need('admin')
    if e:
        return e
    calls = {'account': '/api/auth/me', 'pricing': '/api/pricing',
             'groups': '/api/client/my-groups', 'coupons': '/api/client/my-coupons'}
    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            futures = {k: ex.submit(ffg, 'GET', p) for k, p in calls.items()}
            result = {k: f.result(timeout=FFG_TIMEOUT + 3) for k, f in futures.items()}
    except UpstreamError as ex:
        return fail(str(ex), 502)
    except Exception:
        return fail('FFGlory did not respond in time.', 502)
    return jsonify(result)


@app.post('/api/admin/coupons')
def admin_create_coupon():
    u, e = need('admin')
    if e:
        return e
    d = body()
    try:
        basic = int(d.get('basic_credits', 0))
        premium = int(d.get('premium_credits', 0))
    except (TypeError, ValueError):
        return fail('Credit amounts must be whole numbers.')
    if basic < 0 or basic > 100 or premium < 0 or premium > 20 or basic + premium < 1:
        return fail('Basic credits 0-100, premium 0-20, at least one required.')
    try:
        return jsonify(ffg('POST', '/api/client/create-coupon', {'basic_credits': basic, 'premium_credits': premium}))
    except UpstreamError as ex:
        return fail(str(ex), 502)


@app.post('/api/admin/coupons/cancel')
def admin_cancel_coupon():
    u, e = need('admin')
    if e:
        return e
    code = str(body().get('code') or '').strip().upper()
    if not re.fullmatch(r'[A-Z0-9-]{3,40}', code):
        return fail('Enter a valid coupon code.')
    try:
        return jsonify(ffg('POST', '/api/client/cancel-coupon', {'code': code}))
    except UpstreamError as ex:
        return fail(str(ex), 502)


@app.get('/api/admin/regions')
def admin_regions():
    """Default prices when no user is given; a reseller's effective prices when ?user= is given."""
    u, e = need('admin')
    if e:
        return e
    user = request.args.get('user', '').strip()
    try:
        regions = upstream_regions()
    except UpstreamError as ex:
        return fail(str(ex), 502)
    with tx() as c:
        if user and not c.execute("SELECT 1 FROM users WHERE name=? AND role='reseller'", (user,)).fetchone():
            return fail('Reseller not found.', 404)
        rows = region_rows(c, regions, user or None)
    return jsonify({'regions': rows})


@app.post('/api/admin/regions')
def admin_regions_save():
    u, e = need('admin')
    if e:
        return e
    d = body()
    user = str(d.get('user') or '').strip()
    rows = d.get('regions')
    if not isinstance(rows, list) or len(rows) > 400:
        return fail('Invalid region list.')
    try:
        known = {str(r.get('id')) for r in upstream_regions() if r.get('id')}
    except UpstreamError as ex:
        return fail(str(ex), 502)
    parsed = []  # validate everything before writing anything
    for row in rows:
        if not isinstance(row, dict):
            return fail('Invalid region row.')
        rid = str(row.get('id') or '')
        if rid not in known:
            return fail('Unknown region: ' + rid)
        raw = row.get('price')
        if raw in (None, ''):
            if not user:
                return fail('Set a default price for ' + rid + '.')
            price = None  # blank override means "use the default"
        else:
            try:
                price = round(float(raw), 2)
            except (TypeError, ValueError):
                return fail('Enter valid prices.')
            if price < 0 or price > 100000000:
                return fail('Price out of range.')
        parsed.append((rid, 1 if row.get('enabled') else 0, price))
    with tx() as c:
        if user and not c.execute("SELECT 1 FROM users WHERE name=? AND role='reseller'", (user,)).fetchone():
            return fail('Reseller not found.', 404)
        for rid, enabled, price in parsed:
            if user:
                if price is None:
                    c.execute('DELETE FROM reseller_prices WHERE user=? AND region_id=?', (user, rid))
                else:
                    c.execute('INSERT OR REPLACE INTO reseller_prices(user,region_id,enabled,price) VALUES(?,?,?,?)',
                              (user, rid, enabled, price))
            else:
                c.execute('INSERT OR REPLACE INTO region_defaults(region_id,enabled,price) VALUES(?,?,?)',
                          (rid, enabled, price))
    return jsonify({'ok': True})


# ---------- admin: resellers, wallets ----------
@app.get('/api/admin/resellers')
def admin_resellers():
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        rows = c.execute("SELECT u.name, u.currency, u.balance, u.created, "
                         "(SELECT COUNT(*) FROM reseller_prices p WHERE p.user=u.name) AS overrides "
                         "FROM users u WHERE u.role='reseller' ORDER BY u.name").fetchall()
        currencies = [dict(r) for r in c.execute('SELECT code,name,rate FROM currencies ORDER BY code')]
    return jsonify({'resellers': [dict(r) for r in rows], 'currencies': currencies, 'base': BASE_CURRENCY})


@app.post('/api/admin/resellers')
def admin_add_reseller():
    u, e = need('admin')
    if e:
        return e
    d = body()
    name = str(d.get('username') or '').strip()
    pw = str(d.get('password') or '')
    cur = str(d.get('currency') or '').strip().upper() or None
    if not re.fullmatch(r'[A-Za-z0-9 _.@-]{3,40}', name):
        return fail('Username: 3-40 letters, numbers, spaces, or _ . @ -')
    if len(pw) < 6:
        return fail('Password must be at least 6 characters.')
    with tx() as c:
        if c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
            return fail('That username already exists.', 409)
        if cur and not c.execute('SELECT 1 FROM currencies WHERE code=?', (cur,)).fetchone():
            return fail('Unknown currency.')
        c.execute('INSERT INTO users(name,pass_hash,role,balance,currency,created) VALUES(?,?,?,?,?,?)',
                  (name, generate_password_hash(pw), 'reseller', 0, cur, now()))
    return jsonify({'ok': True})


@app.get('/api/admin/users')
def admin_users():
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        rows = c.execute("SELECT u.name,u.role,u.currency,u.balance,u.created,"
                         "(SELECT COUNT(*) FROM reseller_prices p WHERE p.user=u.name) AS overrides "
                         "FROM users u ORDER BY CASE u.role WHEN 'admin' THEN 0 ELSE 1 END, u.name").fetchall()
        currencies = [dict(r) for r in c.execute('SELECT code,name,rate FROM currencies ORDER BY code')]
    return jsonify({'users': [dict(r) for r in rows], 'currencies': currencies, 'base': BASE_CURRENCY})


@app.post('/api/admin/users/<path:name>/password')
def admin_set_password(name):
    """Admins only: set the password of any account (admin or reseller)."""
    u, e = need('admin')
    if e:
        return e
    pw = str(body().get('password') or '')
    if len(pw) < 6:
        return fail('Password must be at least 6 characters.')
    with tx() as c:
        if not c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
            return fail('User not found.', 404)
        c.execute('UPDATE users SET pass_hash=? WHERE name=?', (generate_password_hash(pw), name))
    return jsonify({'ok': True})


RENAME_REFS = [('reseller_prices', 'user'), ('transactions', 'user'), ('transactions', 'actor'),
               ('orders', 'user'), ('activity', 'user'), ('activity', 'actor')]


@app.post('/api/admin/users/<path:name>/rename')
def admin_rename(name):
    """Admins only: change the username of any account and keep its history and login session."""
    u, e = need('admin')
    if e:
        return e
    new = str(body().get('username') or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9 _.@-]{3,40}', new):
        return fail('Username: 3-40 letters, numbers, spaces, or _ . @ -')
    if new == name:
        return jsonify({'ok': True})
    with LOCK:
        with tx() as c:
            if not c.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
                return fail('User not found.', 404)
            if c.execute('SELECT 1 FROM users WHERE name=?', (new,)).fetchone():
                return fail('That username is already taken.', 409)
            c.execute('UPDATE users SET name=? WHERE name=?', (new, name))
            for t, col in RENAME_REFS:
                c.execute(f'UPDATE {t} SET {col}=? WHERE {col}=?', (new, name))
    for s in SESSIONS.values():
        if s['name'] == name:
            s['name'] = new
    return jsonify({'ok': True})


@app.post('/api/admin/resellers/<path:name>/edit')
def admin_edit_reseller(name):
    """Edit a reseller account. Send 'password' to change it; send 'currency' ('' removes it)."""
    u, e = need('admin')
    if e:
        return e
    d = body()
    pw = d.get('password')
    if pw and len(str(pw)) < 6:
        return fail('Password must be at least 6 characters.')
    cur = None
    if 'currency' in d:
        cur = str(d.get('currency') or '').strip().upper() or None
    with tx() as c:
        row = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
        if not row or row['role'] != 'reseller':
            return fail('Reseller not found.', 404)
        if cur and not c.execute('SELECT 1 FROM currencies WHERE code=?', (cur,)).fetchone():
            return fail('Unknown currency.')
        if pw:
            c.execute('UPDATE users SET pass_hash=? WHERE name=?', (generate_password_hash(str(pw)), name))
        if 'currency' in d:
            c.execute('UPDATE users SET currency=? WHERE name=?', (cur, name))
    return jsonify({'ok': True})


@app.delete('/api/admin/resellers/<path:name>')
def admin_delete_reseller(name):
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        row = c.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone()
        if not row or row['role'] != 'reseller':
            return fail('Reseller not found.', 404)
        c.execute('DELETE FROM reseller_prices WHERE user=?', (name,))
        c.execute('DELETE FROM users WHERE name=?', (name,))
    for tok, s in list(SESSIONS.items()):
        if s['name'] == name:
            SESSIONS.pop(tok, None)
    return jsonify({'ok': True})


@app.post('/api/admin/wallet')
def admin_wallet():
    u, e = need('admin')
    if e:
        return e
    d = body()
    name = str(d.get('name') or '').strip()
    try:
        amt = round(float(d.get('amount')), 2)
    except (TypeError, ValueError):
        return fail('Enter a valid amount.')
    if amt == 0 or abs(amt) > 10000000:
        return fail('Amount must be non-zero and within range.')
    note = str(d.get('note') or '')[:150]
    with LOCK:
        with tx() as c:
            row = c.execute("SELECT role,balance FROM users WHERE name=?", (name,)).fetchone()
            if not row or row['role'] != 'reseller':
                return fail('Reseller not found.', 404)
            if amt < 0 and money(row['balance']) + amt < 0:
                return fail('Deduction is more than the wallet balance.')
            c.execute('UPDATE users SET balance=balance+? WHERE name=?', (amt, name))
            record_tx(c, name, 'topup' if amt > 0 else 'deduct', amt, u['name'],
                      note or ('Admin top-up' if amt > 0 else 'Admin deduction'))
            new = c.execute('SELECT balance FROM users WHERE name=?', (name,)).fetchone()['balance']
    return jsonify({'ok': True, 'balance': money(new)})


@app.get('/api/transactions')
def transactions():
    u, e = need()
    if e:
        return e
    with tx() as c:
        code, rate = rate_for(c, u['currency'])
        if u['role'] == 'admin':
            rows = c.execute('SELECT * FROM transactions ORDER BY id DESC LIMIT 500').fetchall()
        else:
            rows = c.execute('SELECT * FROM transactions WHERE user=? ORDER BY id DESC LIMIT 300',
                             (u['name'],)).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        item['display'] = fmt(r['amount'], code, rate)
        out.append(item)
    return jsonify({'transactions': out})


# ---------- admin: currencies ----------
@app.get('/api/admin/currencies')
def admin_currencies():
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        rows = [dict(r) for r in c.execute('SELECT code,name,rate FROM currencies ORDER BY code')]
    return jsonify({'currencies': rows})


@app.post('/api/admin/currencies')
def admin_currency_save():
    u, e = need('admin')
    if e:
        return e
    d = body()
    code = str(d.get('code') or '').strip().upper()
    name = str(d.get('name') or '').strip()[:40]
    if not re.fullmatch(r'[A-Z]{2,5}', code) or code == BASE_CURRENCY:
        return fail('Currency code must be 2-5 letters and not ' + BASE_CURRENCY + '.')
    try:
        rate = float(d.get('rate'))
    except (TypeError, ValueError):
        return fail('Enter a valid rate.')
    if rate <= 0 or rate > 10000000:
        return fail('Rate must be above 0 (units of this currency per 1 ' + BASE_CURRENCY + ').')
    with tx() as c:
        c.execute('INSERT OR REPLACE INTO currencies(code,name,rate) VALUES(?,?,?)', (code, name or code, rate))
    return jsonify({'ok': True})


@app.delete('/api/admin/currencies/<code>')
def admin_currency_delete(code):
    u, e = need('admin')
    if e:
        return e
    with tx() as c:
        c.execute('UPDATE users SET currency=NULL WHERE currency=?', (code,))
        c.execute('DELETE FROM currencies WHERE code=?', (code,))
    return jsonify({'ok': True})


# ---------- admin: backup and restore ----------
@app.get('/api/admin/backup')
def admin_backup():
    u, e = need('admin')
    if e:
        return e
    data = {'app': APP_TITLE, 'created': now(), 'tables': {}}
    with tx() as c:
        for t in TABLES:
            data['tables'][t] = [dict(r) for r in c.execute(f'SELECT * FROM {t}')]
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    return Response(json.dumps(data, indent=2), mimetype='application/json',
                    headers={'Content-Disposition': f'attachment; filename=scrapy-xiter-backup-{stamp}.json'})


@app.post('/api/admin/restore')
def admin_restore():
    u, e = need('admin')
    if e:
        return e
    tables = body().get('tables')
    if not isinstance(tables, dict):
        return fail('This is not a valid backup file.')
    for t in TABLES:
        rows = tables.get(t, [])
        if not isinstance(rows, list) or len(rows) > 200000:
            return fail('Backup table is invalid: ' + t)
    try:
        with LOCK:
            with tx() as c:
                for t in TABLES:
                    cols = [r['name'] for r in c.execute(f'PRAGMA table_info({t})')]
                    c.execute(f'DELETE FROM {t}')
                    for row in tables.get(t, []):
                        if not isinstance(row, dict):
                            raise ValueError('bad row')
                        keys = [k for k in cols if k in row]
                        if not keys:
                            continue
                        c.execute(f'INSERT OR REPLACE INTO {t} ({",".join(keys)}) VALUES ({",".join(["?"] * len(keys))})',
                                  [row[k] for k in keys])
    except (ValueError, sqlite3.Error):
        return fail('Restore failed. Nothing was changed.', 400)
    seed_admins()
    return jsonify({'ok': True})


INDEX_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SCRAPY XITER | RESELLER PORTAL</title>
<style>
:root{--bg:#000;--panel:#0b0712;--line:#2b1b46;--txt:#f3f0ff;--mut:#9d91bd;--acc:#7c3aed;--acc2:#a855f7;--ok:#22c55e;--bad:#ef4444}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--txt);font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:14px;min-height:100vh}
.hidden{display:none!important}
button{font:inherit;cursor:pointer;background:#140c20;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 13px}
button:hover{border-color:var(--acc)}
button:disabled{opacity:.5;cursor:default}
button.primary{background:var(--acc);border:0;color:#fff;font-weight:600}
button.primary:hover{background:var(--acc2);border-color:var(--acc2)}
button.danger{border-color:#7f1d1d;color:#fca5a5}
input,select{font:inherit;background:#050308;color:var(--txt);border:1px solid var(--line);border-radius:9px;padding:9px 11px;width:100%}
input:focus,select:focus{outline:none;border-color:var(--acc)}
.field{margin-bottom:12px}.field label{display:block;font-size:12px;color:var(--mut);margin-bottom:5px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px;margin-bottom:14px}
.muted{color:var(--mut);font-size:12px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.grow{flex:1;min-width:0}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:middle}
.tag{display:inline-block;padding:2px 8px;border-radius:99px;font-size:11px;border:1px solid var(--line)}
.on{color:var(--ok)}.off{color:var(--bad)}
h1{font-size:18px;margin:0 0 12px}h2{font-size:15px;margin:0 0 12px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
/* login */
#login{position:fixed;inset:0;display:grid;place-items:center;padding:18px;z-index:20;transition:opacity .4s}
#login.out{opacity:0;pointer-events:none}
.login-box{width:100%;max-width:360px;background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:30px 24px;animation:rise .4s ease both}
.brand{text-align:center;font-weight:800;letter-spacing:2px;font-size:16px;color:#fff}
.brand small{display:block;color:var(--mut);letter-spacing:3px;font-size:10px;margin-top:4px}
@keyframes rise{from{opacity:0;transform:translateY(18px) scale(.97)}to{opacity:1;transform:none}}
/* splash */
#splash{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;background:#000;z-index:50;transition:opacity .5s}
#splash.out{opacity:0;pointer-events:none}
/* app shell */
#app{display:grid;grid-template-columns:230px 1fr;min-height:100vh}
aside{background:#050308;border-right:1px solid var(--line);padding:16px;position:sticky;top:0;height:100vh;overflow:auto}
aside nav button{display:block;width:100%;text-align:left;border:0;background:transparent;padding:9px 10px;border-radius:9px;margin-bottom:3px}
aside nav button.active,aside nav button:hover{background:#1a0f2e;color:#fff}
aside .sect{font-size:10px;letter-spacing:2px;color:var(--mut);margin:14px 0 6px;text-transform:uppercase}
.adminonly{display:none}
body.is-admin .adminonly{display:block}
main{padding:18px;min-width:0}
.sec{display:none}.sec.active{display:block;animation:rise .3s ease}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#140c20;border:1px solid var(--acc);padding:10px 16px;border-radius:10px;z-index:99;animation:rise .3s}
@media(max-width:800px){#app{grid-template-columns:1fr}aside{position:static;height:auto}}
</style></head>
<body>

<div id="splash" class="hidden"><div class="brand" id="splashName"></div></div>

<div id="login"><form class="login-box" id="loginForm">
  <div class="brand">SCRAPY XITER<small>RESELLER PORTAL</small></div>
  <div class="field" style="margin-top:22px"><label>Username</label><input id="lu" autocomplete="username" required></div>
  <div class="field"><label>Password</label><input id="lp" type="password" autocomplete="current-password" required></div>
  <button class="primary" id="lbtn" style="width:100%;margin-top:6px">Log in</button>
  <div id="lerr" style="color:#fca5a5;text-align:center;margin-top:10px;min-height:16px;font-size:12px"></div>
</form></div>

<div id="app" class="hidden">
<aside>
  <div class="brand" style="text-align:left;font-size:13px;margin-bottom:16px">SCRAPY XITER<small>RESELLER PORTAL</small></div>
  <div class="muted" id="who"></div>
  <div class="card" style="margin:12px 0;padding:12px"><div class="muted">Wallet</div><b id="wallet" style="font-size:17px">—</b></div>
  <nav>
    <div class="sect">Glory FF Pro</div>
    <button data-tab="store" class="active">Store &amp; launch</button>
    <button data-tab="orders">Groups</button>
    <button data-tab="tx">Transactions</button>
    <div class="adminonly">
      <div class="sect">Admin</div>
      <button data-tab="aoverview">Overview</button>
      <button data-tab="acoupons">Coupons</button>
      <button data-tab="aresellers">Accounts</button>
      <button data-tab="adefaults">Region prices</button>
      <button data-tab="acurr">Currencies</button>
      <button data-tab="abackup">Backup &amp; restore</button>
    </div>
    <div class="sect">Account</div>
    <button data-tab="account">Change password</button>
    <button id="logout">Log out</button>
  </nav>
</aside>

<main>
  <section class="sec active" id="s-store">
    <h1>Glory store</h1>
    <div class="grid" id="storeGrid"></div>
    <div class="card" style="margin-top:14px"><h2>Launch a group</h2>
      <div class="field"><label>Region</label><select id="buyRegion"></select></div>
      <div class="field"><label>Clan ID</label><input id="buyClan" maxlength="40" placeholder="Clan ID"></div>
      <button class="primary" onclick="buy()">Buy &amp; launch</button>
      <div class="muted" id="buyMsg" style="margin-top:8px"></div>
    </div>
  </section>

  <section class="sec" id="s-orders">
    <div class="card"><div class="row"><h2 class="grow">Groups</h2><button onclick="loadOrders()">Refresh</button></div><div id="ordersBox"></div></div>
  </section>

  <section class="sec" id="s-tx">
    <div class="card"><h2>Transactions</h2><div id="txBox"></div></div>
  </section>

  <section class="sec" id="s-aoverview">
    <div class="card"><div class="row"><h2 class="grow">FFGlory account</h2><button onclick="loadOverview()">Refresh</button></div><div id="ovBox" class="muted">Loading…</div></div>
  </section>

  <section class="sec" id="s-acoupons">
    <div class="card"><h2>Create coupon</h2>
      <div class="row">
        <div class="grow"><label class="muted">Basic credits</label><input id="cpBasic" type="number" min="0" max="100" value="1"></div>
        <div class="grow"><label class="muted">Premium credits</label><input id="cpPremium" type="number" min="0" max="20" value="0"></div>
      </div>
      <button class="primary" style="margin-top:10px" onclick="createCoupon()">Create coupon</button>
      <div class="muted" id="cpMsg" style="margin-top:8px"></div>
    </div>
    <div class="card"><div class="row"><h2 class="grow">Coupons</h2><button onclick="loadCoupons()">Refresh</button></div><div id="cpList"></div></div>
  </section>

  <section class="sec" id="s-aresellers">
    <div class="card"><h2>Add reseller</h2>
      <div class="field"><label>Username</label><input id="nrUser" maxlength="40"></div>
      <div class="field"><label>Password (min 6)</label><input id="nrPass" type="password" autocomplete="new-password"></div>
      <div class="field"><label>Currency</label><select id="nrCur"></select></div>
      <button class="primary" onclick="addReseller()">Add reseller</button>
      <div class="muted" id="nrMsg" style="margin-top:8px"></div>
    </div>
    <div class="card"><div class="row"><h2 class="grow">Accounts</h2><button onclick="loadResellers()">Refresh</button></div><div id="rsList"></div></div>
  </section>

  <section class="sec" id="s-adefaults">
    <div class="card">
      <h2>Region prices</h2>
      <div class="field"><label>Edit prices for</label>
        <select id="prodUser" onchange="setProductUser(this.value)"><option value="">Default prices (all resellers)</option></select>
      </div>
      <div class="muted" style="margin-bottom:8px">Prices are in LKR. Leave a reseller's price blank to use the default price.</div>
      <div class="tablewrap" id="regBox"></div>
      <button class="primary" style="margin-top:12px" onclick="saveRegionEditor()">Save prices</button>
    </div>
  </section>

  <section class="sec" id="s-acurr">
    <div class="card"><h2>Currencies</h2><div class="muted" style="margin-bottom:10px">Rate = how many units of the currency equal 1 LKR.</div><div id="curList"></div></div>
    <div class="card"><h2>Add or update currency</h2>
      <div class="row">
        <div class="grow"><label class="muted">Code</label><input id="ccCode" maxlength="5" placeholder="USD"></div>
        <div class="grow"><label class="muted">Name</label><input id="ccName" maxlength="40" placeholder="US Dollar"></div>
        <div class="grow"><label class="muted">Rate per 1 LKR</label><input id="ccRate" type="number" step="0.000001" placeholder="0.0029"></div>
      </div>
      <button class="primary" style="margin-top:10px" onclick="saveCurrency()">Save currency</button>
    </div>
  </section>

  <section class="sec" id="s-abackup">
    <div class="card"><h2>Backup</h2><div class="muted" style="margin-bottom:10px">Downloads every table, including accounts and transactions.</div><button class="primary" onclick="downloadBackup()">Download backup</button></div>
    <div class="card"><h2>Restore</h2><div class="muted" style="margin-bottom:10px">Restoring replaces all current data.</div>
      <input type="file" id="restoreFile" accept="application/json" style="margin-bottom:10px"><br>
      <button class="danger" onclick="restoreBackup()">Restore from file</button>
    </div>
  </section>

  <section class="sec" id="s-account">
    <div class="card"><h2>Change password</h2>
      <div class="field"><label>Current password</label><input id="pwOld" type="password" autocomplete="current-password"></div>
      <div class="field"><label>New password (min 6)</label><input id="pwNew" type="password" autocomplete="new-password"></div>
      <button class="primary" onclick="changePassword()">Update password</button>
      <div class="muted" id="pwMsg" style="margin-top:8px"></div>
    </div>
  </section>
</main>
</div>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let TOKEN=localStorage.getItem('sxr_token')||'',ME=null,STORE=[],ORDERS=[],REG=[],RS=[],CURS=[],PRODUCT_USER='';

function toast(m){const t=document.createElement('div');t.className='toast';t.textContent=m;document.body.appendChild(t);setTimeout(()=>t.remove(),2800)}

async function api(path,o={}){
  const h={'Content-Type':'application/json'};
  if(TOKEN)h.Authorization='Bearer '+TOKEN;
  const method=o.method||(o.body!==undefined?'POST':'GET');
  let r;
  try{r=await fetch(path,{method,headers:h,body:o.body!==undefined?JSON.stringify(o.body):undefined})}
  catch(e){return {ok:false,status:0,data:{error:'Network error.'}}}
  let data={};try{data=await r.json()}catch(e){}
  if(r.status===401&&path!=='/api/login')logout(true);
  return {ok:r.ok,status:r.status,data};
}

/* login and splash */
function showLogin(){$('app').classList.add('hidden');$('login').classList.remove('hidden','out');$('splash').classList.add('hidden')}
function logout(silent){
  if(TOKEN)fetch('/api/logout',{method:'POST',headers:{Authorization:'Bearer '+TOKEN}}).catch(()=>{});
  TOKEN='';localStorage.removeItem('sxr_token');ME=null;showLogin();
  if(silent)toast('Session ended. Log in again.');
}
$('logout').onclick=()=>logout(false);

async function boot(){
  const r=await api('/api/me');
  if(!r.ok)return false;
  ME=r.data;
  $('who').textContent=ME.name+' · '+ME.role.toUpperCase();
  $('wallet').textContent=ME.balance_display;
  document.body.classList.toggle('is-admin',ME.role==='admin');
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  show('store');
  return true;
}

$('loginForm').onsubmit=async e=>{
  e.preventDefault();
  $('lerr').textContent='';$('lbtn').disabled=true;
  const r=await api('/api/login',{body:{username:$('lu').value.trim(),password:$('lp').value}});
  $('lbtn').disabled=false;
  if(!r.ok){
    $('lerr').textContent=r.data.error||'Login failed.';
    document.querySelector('.login-box').animate([{transform:'translateX(-8px)'},{transform:'translateX(8px)'},{transform:'translateX(0)'}],{duration:260});
    return;
  }
  TOKEN=r.data.token;localStorage.setItem('sxr_token',TOKEN);
  $('splashName').textContent='Welcome, '+r.data.user.name;
  $('splash').classList.remove('hidden','out');
  await new Promise(res=>setTimeout(res,1100));
  const ok=await boot();
  if(!ok){showLogin();return}
  $('splash').classList.add('out');
  setTimeout(()=>$('splash').classList.add('hidden'),500);
};

/* tabs */
const LOADERS={store:loadStore,orders:loadOrders,tx:loadTx,aoverview:loadOverview,acoupons:loadCoupons,
  aresellers:loadResellers,adefaults:loadRegionEditorInit,acurr:loadCurrencies};
function show(t){
  document.querySelectorAll('.sec').forEach(s=>s.classList.toggle('active',s.id==='s-'+t));
  document.querySelectorAll('nav [data-tab]').forEach(b=>b.classList.toggle('active',b.dataset.tab===t));
  const f=LOADERS[t];if(f)f();
}
document.querySelectorAll('nav [data-tab]').forEach(b=>b.onclick=()=>show(b.dataset.tab));

/* store */
async function loadStore(){
  const r=await api('/api/store');
  if(!r.ok)return toast(r.data.error||'Could not load store.');
  STORE=r.data.regions;
  if(ME)$('wallet').textContent=r.data.balance_display;
  $('storeGrid').innerHTML=STORE.map((x,i)=>`<div class="card"><b>${esc(x.region_name)}</b> <span class="tag">${esc(x.tier)}</span><div style="font-size:20px;margin:10px 0">${esc(x.price_display)}</div><button class="primary" style="width:100%" onclick="pickRegion(${i})">Select</button></div>`).join('')
    ||'<div class="muted">No regions are enabled for your account yet.</div>';
  $('buyRegion').innerHTML=STORE.map(x=>`<option value="${esc(x.id)}">${esc(x.region_name)} · ${esc(x.tier)} · ${esc(x.price_display)}</option>`).join('')||'<option value="">No regions</option>';
}
function pickRegion(i){$('buyRegion').value=STORE[i].id;$('buyClan').focus()}
async function buy(){
  const region=$('buyRegion').value,clan=$('buyClan').value.trim();
  if(!region||!clan)return toast('Choose a region and enter a clan ID.');
  const x=STORE.find(v=>v.id===region);
  if(!x)return toast('Refresh the store first.');
  if(!confirm(`Launch ${x.region_name} for ${x.price_display}?`))return;
  const rid=(crypto.randomUUID?crypto.randomUUID():Date.now()+'-'+Math.random().toString(36).slice(2));
  $('buyMsg').textContent='Launching…';
  const r=await api('/api/buy',{body:{region,clan_id:clan,request_id:rid}});
  $('buyMsg').textContent=r.ok?`Launched. Group ID: ${r.data.group_id}`:(r.data.error||'Purchase failed.');
  if(r.ok){$('buyClan').value='';boot();loadOrders()}
}

/* groups */
function statusTag(s){
  const v=String(s||'unknown').toLowerCase();
  const on=['active','running','online','enabled','started'].includes(v);
  return `<span class="${on?'on':'off'}">● ${esc(s||'unknown')}</span>`;
}
async function loadOrders(){
  const r=await api('/api/orders');
  if(!r.ok)return toast(r.data.error||'Could not load groups.');
  ORDERS=r.data.orders;
  const admin=ME&&ME.role==='admin';
  $('ordersBox').innerHTML=ORDERS.length?`<div class="tablewrap"><table><thead><tr><th>Region</th><th>Clan</th><th>Group</th>${admin?'<th>Owner</th>':''}<th>Status</th><th>Actions</th></tr></thead><tbody>${ORDERS.map((o,i)=>`<tr><td>${esc(o.region_name)}</td><td>${esc(o.clan_id)}</td><td class="mono">${esc(o.group_id)}</td>${admin?`<td>${esc(o.user)}</td>`:''}<td>${statusTag(o.status)}</td><td><div class="row"><button onclick="groupAction(${i},'get-glory')">Glory</button><button onclick="groupAction(${i},'get-clan-info')">Clan info</button><button onclick="groupAction(${i},'restart')">Restart</button><button onclick="groupAction(${i},'stop')">Stop</button>${admin?`<button class="danger" onclick="groupAction(${i},'delete')">Delete</button>`:''}</div></td></tr>`).join('')}</tbody></table></div>`:'<div class="muted">No groups yet.</div>';
}
async function groupAction(i,a){
  const o=ORDERS[i];if(!o)return;
  if(['stop','restart','delete'].includes(a)&&!confirm(a.toUpperCase()+' this group?'+(a==='delete'?' This is permanent.':'')))return;
  const r=await api('/api/group-action',{body:{group_id:o.group_id,action:a}});
  if(!r.ok)return toast(r.data.error||'Action failed.');
  if(a==='get-glory'||a==='get-clan-info')alert(JSON.stringify(r.data,null,2));else toast('Done.');
  loadOrders();
}

/* transactions */
async function loadTx(){
  const r=await api('/api/transactions');
  if(!r.ok)return toast(r.data.error||'Could not load transactions.');
  const rows=r.data.transactions,admin=ME&&ME.role==='admin';
  $('txBox').innerHTML=rows.length?`<div class="tablewrap"><table><thead><tr><th>When (UTC)</th>${admin?'<th>Reseller</th>':''}<th>Type</th><th>Amount</th><th>Note</th></tr></thead><tbody>${rows.map(t=>`<tr><td>${esc(t.created)}</td>${admin?`<td>${esc(t.user)}</td>`:''}<td>${esc(t.kind)}</td><td class="${t.amount<0?'off':'on'}">${esc(t.display)}</td><td>${esc(t.note)}</td></tr>`).join('')}</tbody></table></div>`:'<div class="muted">No transactions yet.</div>';
}

/* admin: overview and coupons */
async function loadOverview(){
  const r=await api('/api/admin/overview');
  if(!r.ok){$('ovBox').textContent=r.data.error||'Could not reach FFGlory.';return}
  const a=r.data.account||{},g=r.data.groups||[],p=r.data.pricing||{};
  const regions=(p.regions||[]).length;
  $('ovBox').innerHTML=`<div class="grid">
    <div class="card"><div class="muted">Basic credits</div><b style="font-size:22px">${esc(a.basic_credits??0)}</b></div>
    <div class="card"><div class="muted">Premium credits</div><b style="font-size:22px">${esc(a.premium_credits??0)}</b></div>
    <div class="card"><div class="muted">Max groups</div><b style="font-size:22px">${esc(a.max_groups??'—')}</b></div>
    <div class="card"><div class="muted">Groups on account</div><b style="font-size:22px">${g.length}</b></div>
    <div class="card"><div class="muted">Regions available</div><b style="font-size:22px">${regions}</b></div></div>`;
}
async function loadCoupons(){
  const r=await api('/api/admin/overview');
  if(!r.ok){$('cpList').textContent=r.data.error||'Could not load coupons.';return}
  const c=r.data.coupons||[];
  $('cpList').innerHTML=c.length?c.map(x=>`<div class="card row"><div class="grow"><b class="mono">${esc(x.code)}</b><div class="muted">Basic ${esc(x.basic_credits)} · Premium ${esc(x.premium_credits)} · ${esc(x.status)}</div></div>${x.status==='active'?`<button class="danger" onclick="cancelCoupon('${esc(x.code)}')">Cancel</button>`:''}</div>`).join(''):'<div class="muted">No coupons.</div>';
}
async function createCoupon(){
  const r=await api('/api/admin/coupons',{body:{basic_credits:Number($('cpBasic').value),premium_credits:Number($('cpPremium').value)}});
  $('cpMsg').textContent=r.ok?'Coupon created: '+(r.data.code||JSON.stringify(r.data)):(r.data.error||'Failed.');
  if(r.ok)loadCoupons();
}
async function cancelCoupon(code){
  if(!confirm('Cancel coupon '+code+'?'))return;
  const r=await api('/api/admin/coupons/cancel',{body:{code}});
  toast(r.ok?'Coupon cancelled.':(r.data.error||'Failed.'));
  loadCoupons();
}

/* admin: resellers */
async function loadResellers(){
  const r=await api('/api/admin/users');
  if(!r.ok)return toast(r.data.error||'Could not load accounts.');
  RS=r.data.users;CURS=r.data.currencies;
  const curOpts=`<option value="">None (LKR)</option>`+CURS.map(c=>`<option value="${esc(c.code)}">${esc(c.code)} · ${esc(c.name)}</option>`).join('');
  $('nrCur').innerHTML=curOpts;
  $('rsList').innerHTML=RS.length?`<div class="tablewrap"><table><thead><tr><th>Account</th><th>Role</th><th>Currency</th><th>Wallet (LKR)</th><th>Price overrides</th><th>Actions</th></tr></thead><tbody>${RS.map((x,i)=>{const adm=x.role==='admin';return `<tr><td><b>${esc(x.name)}</b><div class="muted">${esc(x.created)}</div></td><td><span class="tag">${esc(x.role)}</span></td>
    <td>${adm?'<span class="muted">—</span>':`<select style="width:auto" onchange="editReseller(${i},{currency:this.value})"><option value="" ${x.currency?'':'selected'}>None (LKR)</option>${CURS.map(c=>`<option value="${esc(c.code)}" ${c.code===x.currency?'selected':''}>${esc(c.code)} · ${esc(c.name)}</option>`).join('')}</select>`}</td>
    <td>${adm?'—':esc(Number(x.balance).toFixed(2))}</td><td>${adm?'—':x.overrides}</td>
    <td><div class="row">${adm?'':`<button onclick="topUp(${i})">Top up</button>`}<button onclick="setUserPassword(${i})">Password</button><button onclick="renameUser(${i})">Username</button>${adm?'':`<button class="danger" onclick="deleteReseller(${i})">Delete</button>`}</div></td></tr>`}).join('')}</tbody></table></div>`:'<div class="muted">No accounts yet.</div>';
}
async function addReseller(){
  const r=await api('/api/admin/resellers',{body:{username:$('nrUser').value.trim(),password:$('nrPass').value,currency:$('nrCur').value}});
  $('nrMsg').textContent=r.ok?'Reseller added.':(r.data.error||'Failed.');
  if(r.ok){$('nrUser').value='';$('nrPass').value='';loadResellers()}
}
async function editReseller(i,patch){
  const r=await api('/api/admin/resellers/'+encodeURIComponent(RS[i].name)+'/edit',{body:patch});
  toast(r.ok?'Saved.':(r.data.error||'Failed.'));
  loadResellers();
}
async function setUserPassword(i){
  const pw=prompt('New password for '+RS[i].name+' (min 6 characters)');
  if(!pw)return;
  const r=await api('/api/admin/users/'+encodeURIComponent(RS[i].name)+'/password',{body:{password:pw}});
  toast(r.ok?'Password updated.':(r.data.error||'Failed.'));
}
async function renameUser(i){
  const v=prompt('New username for '+RS[i].name+' (3-40 characters)',RS[i].name);
  if(!v||v.trim()===RS[i].name)return;
  const r=await api('/api/admin/users/'+encodeURIComponent(RS[i].name)+'/rename',{body:{username:v.trim()}});
  toast(r.ok?'Username changed.':(r.data.error||'Failed.'));
  loadResellers();
}
async function topUp(i){
  const v=prompt('Amount in LKR for '+RS[i].name+' (use a minus sign to deduct)');
  if(v===null)return;
  const note=prompt('Note (optional)')||'';
  const r=await api('/api/admin/wallet',{body:{name:RS[i].name,amount:Number(v),note}});
  toast(r.ok?'Wallet now LKR '+r.data.balance.toFixed(2):(r.data.error||'Failed.'));
  loadResellers();
}
async function deleteReseller(i){
  if(!confirm('Delete reseller '+RS[i].name+'? Their order and transaction history is kept.'))return;
  const r=await api('/api/admin/resellers/'+encodeURIComponent(RS[i].name),{method:'DELETE'});
  toast(r.ok?'Reseller deleted.':(r.data.error||'Failed.'));
  loadResellers();
}

/* admin: region prices (defaults or per reseller) */
async function loadRegionEditorInit(){
  const r=await api('/api/admin/resellers');
  if(r.ok){
    RS=r.data.resellers;
    $('prodUser').innerHTML='<option value="">Default prices (all resellers)</option>'+RS.map(x=>`<option value="${esc(x.name)}" ${x.name===PRODUCT_USER?'selected':''}>${esc(x.name)}</option>`).join('');
  }
  loadRegionEditor();
}
function setProductUser(v){PRODUCT_USER=v;loadRegionEditor()}
async function loadRegionEditor(){
  const q=PRODUCT_USER?'?user='+encodeURIComponent(PRODUCT_USER):'';
  const r=await api('/api/admin/regions'+q);
  if(!r.ok)return toast(r.data.error||'Could not load regions.');
  REG=r.data.regions;
  const isDef=!PRODUCT_USER;
  $('regBox').innerHTML=REG.length?`<table><thead><tr><th>Region</th><th>Tier</th><th>On</th><th>${isDef?'Price (LKR)':'Override (LKR)'}</th></tr></thead><tbody>${REG.map((x,i)=>`<tr><td>${esc(x.region_name)}<div class="muted">${esc(x.region_code)}</div></td><td>${esc(x.tier)}</td><td><input type="checkbox" id="rg_en_${i}" ${x.enabled?'checked':''} style="width:auto"></td><td><input id="rg_pr_${i}" type="number" min="0" step="0.01" value="${(isDef||x.has_override)?esc(x.price):''}" placeholder="${isDef?'':'default '+esc(x.default_price)}"></td></tr>`).join('')}</tbody></table>`:'<div class="muted">No regions returned by FFGlory.</div>';
}
async function saveRegionEditor(){
  const regions=REG.map((x,i)=>{const raw=$('rg_pr_'+i).value.trim();return {id:x.id,enabled:$('rg_en_'+i).checked,price:raw===''?null:Number(raw)}});
  const r=await api('/api/admin/regions',{body:{user:PRODUCT_USER,regions}});
  toast(r.ok?'Prices saved.':(r.data.error||'Save failed.'));
  if(r.ok)loadRegionEditor();
}

/* admin: currencies */
async function loadCurrencies(){
  const r=await api('/api/admin/currencies');
  if(!r.ok)return toast(r.data.error||'Could not load currencies.');
  CURS=r.data.currencies;
  $('curList').innerHTML=CURS.length?`<div class="tablewrap"><table><thead><tr><th>Code</th><th>Name</th><th>Rate per 1 LKR</th><th></th></tr></thead><tbody>${CURS.map(c=>`<tr><td>${esc(c.code)}</td><td>${esc(c.name)}</td><td>${esc(c.rate)}</td><td><button class="danger" onclick="deleteCurrency('${esc(c.code)}')">Remove</button></td></tr>`).join('')}</tbody></table></div>`:'<div class="muted">No currencies yet. Accounts without a currency use LKR.</div>';
}
async function saveCurrency(){
  const r=await api('/api/admin/currencies',{body:{code:$('ccCode').value.trim().toUpperCase(),name:$('ccName').value.trim(),rate:Number($('ccRate').value)}});
  toast(r.ok?'Currency saved.':(r.data.error||'Failed.'));
  if(r.ok){loadCurrencies()}
}
async function deleteCurrency(code){
  if(!confirm('Remove '+code+'? Resellers using it fall back to LKR.'))return;
  const r=await api('/api/admin/currencies/'+encodeURIComponent(code),{method:'DELETE'});
  toast(r.ok?'Currency removed.':(r.data.error||'Failed.'));
  loadCurrencies();
}

/* admin: backup and restore */
async function downloadBackup(){
  const r=await fetch('/api/admin/backup',{headers:{Authorization:'Bearer '+TOKEN}});
  if(!r.ok)return toast('Backup failed.');
  const blob=await r.blob();
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download='scrapy-xiter-backup.json';a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),4000);
}
async function restoreBackup(){
  const f=$('restoreFile').files[0];
  if(!f)return toast('Choose a backup file first.');
  if(!confirm('Restore will REPLACE all current data. Continue?'))return;
  let data;
  try{data=JSON.parse(await f.text())}catch(e){return toast('That file is not valid JSON.')}
  const r=await api('/api/admin/restore',{body:data});
  toast(r.ok?'Restore complete.':(r.data.error||'Restore failed.'));
  if(r.ok)boot();
}

/* account */
async function changePassword(){
  const r=await api('/api/password',{body:{old:$('pwOld').value,new:$('pwNew').value}});
  $('pwMsg').textContent=r.ok?'Password changed.':(r.data.error||'Failed.');
  if(r.ok){$('pwOld').value='';$('pwNew').value=''}
}

/* start */
if(TOKEN){boot().then(ok=>{if(!ok)showLogin()})}
</script>
</body></html>
'''


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)
