#!/usr/bin/env python3
"""
SyntheticPulse - Auth & Identity Bridge v5.1 (500+ Scale · Engine v7.1 · TRC20)
Cryptographically verified Supabase JWT auth, crypto-only ($5/7d, $20/30d, $100 lifetime)
order lifecycle with exact expiry & stacking, per-IP rate limiting, paginated trade history,
Telegram alerts, and owner-verified Admin Console APIs.
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote as urlq

import aiohttp
from aiohttp import web
from cryptography.fernet import Fernet

# ── CONFIG ────────────────────────────────────────────────────────────
SUPABASE_URL      = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY      = os.environ.get("SUPABASE_SERVICE_KEY", "")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "")
VAULT_KEY         = os.environ.get("VAULT_KEY", "")
DERIV_CLIENT_ID   = os.environ.get("DERIV_CLIENT_ID", "35g3igfmFoFYpwLXcjbGN")
ALLOWED_ORIGIN    = os.environ.get("ALLOWED_ORIGIN", "https://syntheticpulse-web.vercel.app").rstrip("/")
DEFAULT_BOT_URL   = "https://sp-engine.onrender.com"
_raw_bot_url      = os.environ.get("BOT_URL", "").strip().rstrip("/")
if _raw_bot_url and not _raw_bot_url.startswith(("http://", "https://")):
    _raw_bot_url = "https://" + _raw_bot_url
BOT_URL           = _raw_bot_url or DEFAULT_BOT_URL
CONTROL_SECRET    = os.environ.get("CONTROL_SECRET", "").strip()
AFFILIATE_TOKEN   = os.environ.get("DERIV_AFFILIATE", "HVVJVPTMA2MA")
PORT              = int(os.environ.get("PORT", "10000"))

def _bot_urls():
    urls = [BOT_URL]
    if DEFAULT_BOT_URL not in urls:
        urls.append(DEFAULT_BOT_URL)
    return urls

async def _engine_request(session: aiohttp.ClientSession, method: str, path: str,
                          json_body=None, headers=None, timeout_sec: float = 12.0):
    last_err = "no_response"
    for base in _bot_urls():
        url = f"{base}{path}"
        try:
            async with session.request(method, url, json=json_body, headers=headers,
                                       timeout=aiohttp.ClientTimeout(total=timeout_sec)) as r:
                raw = await r.text()
                try:
                    data = json.loads(raw) if raw else {}
                except Exception:
                    data = {"raw": raw[:200]}
                if r.status == 401:
                    return 401, {
                        "error": "control_secret_mismatch",
                        "detail": "CONTROL_SECRET on sp-auth does not match sp-engine",
                    }, base
                if r.status >= 500 or (r.status == 404 and base != DEFAULT_BOT_URL):
                    last_err = f"HTTP {r.status} from {base}"
                    continue
                return r.status, data if isinstance(data, dict) else {"data": data}, base
        except Exception as e:
            last_err = f"{type(e).__name__}: {e} ({base})"
    return 502, {"error": "engine_unreachable", "detail": last_err, "bot_url": BOT_URL}, BOT_URL

DERIV_TOKEN_URL  = "https://auth.deriv.com/oauth2/token"
DERIV_REST       = "https://api.derivws.com/trading/v1/options"
DEFAULT_REDIRECT = "https://syntheticpulse-web.vercel.app/callback.html"
ALLOWED_REDIRECTS = {
    r.strip() for r in os.environ.get("ALLOWED_REDIRECTS", DEFAULT_REDIRECT).split(",") if r.strip()
}

SESS_TTL = 60
TIER_TTL = 20
BAL_TTL  = 5
JWT_TTL  = 45
MAX_JWT_CACHE = 2000
PLAN_PRICES = {"test": 5, "operator": 20, "institution": 100}
PLAN_DAYS   = {"test": 7, "operator": 30, "institution": None}
AIRTEL_MERCHANT_CODE = os.environ.get("AIRTEL_MERCHANT_CODE", "7360718").strip() or "7360718"
AIRTEL_TXID_RE = re.compile(r"^[A-Za-z0-9._-]{5,64}$")
ADMIN_EMAILS = {
    e.strip().lower()
    for e in os.environ.get("ADMIN_EMAILS", "josephzoe168@gmail.com").split(",")
    if e.strip()
}
TELEGRAM_BOT_TOKEN     = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_ADMIN_CHAT_ID = os.environ.get("TELEGRAM_ADMIN_CHAT_ID", "").strip()
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
LOGINID_RE = re.compile(r"^[A-Za-z0-9_-]+$")

if not all([SUPABASE_URL, SUPABASE_KEY]):
    raise SystemExit("Missing SUPABASE_URL / SUPABASE_SERVICE_KEY")

fernet = Fernet(VAULT_KEY.encode()) if VAULT_KEY else None
HTTP = aiohttp.ClientTimeout(total=25)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def now():
    return datetime.now(timezone.utc)


def iso(dt) -> str:
    return dt.isoformat()


def parse_iso(s: str):
    dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def log(level, msg, **kw):
    print(json.dumps({"t": iso(now()), "lvl": level, "msg": msg, **kw}), flush=True)


async def send_tg_alert(session: aiohttp.ClientSession, text: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_ADMIN_CHAT_ID:
        return
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        async with session.post(url, json={
            "chat_id": TELEGRAM_ADMIN_CHAT_ID,
            "text": text[:3800],
            "disable_web_page_preview": True,
        }, timeout=aiohttp.ClientTimeout(total=6)):
            pass
    except Exception:
        pass


def norm_acct_type(raw_type: str, loginid: str) -> str:
    rt = str(raw_type or "").lower()
    lid = str(loginid or "").upper()
    if rt in ("demo", "virtual") or lid.startswith(("DOT", "DEMO", "VRT")):
        return "demo"
    if rt == "real" or lid.startswith(("ROT", "CR", "VR")):
        return "real"
    return "demo"


# ── STORE: isolated database layer ────────────────────────────────────
class Store:
    def __init__(self, session: aiohttp.ClientSession):
        self.s = session

    def _h(self, extra=None):
        h = {"apikey": SUPABASE_KEY, "Authorization": f"Bearer {SUPABASE_KEY}",
             "Content-Type": "application/json"}
        if extra:
            h.update(extra)
        return h

    async def _req(self, method, path, data=None, prefer=None):
        url = f"{SUPABASE_URL}/rest/v1/{path}"
        headers = self._h({"Prefer": prefer} if prefer else None)
        async with self.s.request(method, url, json=data, headers=headers, timeout=HTTP) as r:
            if r.status >= 300:
                raise RuntimeError(f"db {r.status}: {await r.text()}")
            if method == "GET" or (prefer and "return=representation" in prefer):
                return await r.json()
            return None

    async def rows(self, path):
        return await self._req("GET", path) or []

    async def one(self, path):
        rows = await self.rows(path)
        return rows[0] if rows else None

    async def insert(self, table, row):
        out = await self._req("POST", table, row, "return=representation")
        return out[0] if out else None

    async def update(self, table, query, patch):
        await self._req("PATCH", f"{table}?{query}", patch)
        return True

    async def upsert(self, table, row, on_conflict):
        await self._req("POST", f"{table}?on_conflict={on_conflict}", row,
                        "resolution=merge-duplicates,return=representation")
        return True

    async def profile(self, uid):
        return await self.safe_profile_select(uid)

    async def safe_profile_select(self, uid):
        u_q = urlq(str(uid), safe="")
        try:
            return await self.one(f"sp_profiles?id=eq.{u_q}&select=id,tier,display_name,tier_expires_at,is_admin&limit=1")
        except Exception:
            return await self.one(f"sp_profiles?id=eq.{u_q}&select=id,tier,display_name&limit=1")

    async def safe_update_profile_expiry(self, uid, tier, expires_at_iso=None):
        u_q = f"id=eq.{urlq(str(uid), safe='')}"
        try:
            await self.update("sp_profiles", u_q, {"tier": tier, "tier_expires_at": expires_at_iso})
        except Exception:
            await self.update("sp_profiles", u_q, {"tier": tier})

    async def approved_orders(self, uid):
        return await self.rows(
            f"sp_orders?user_id=eq.{urlq(str(uid), safe='')}&status=eq.approved"
            f"&order=approved_at.asc,created_at.asc&limit=30&select=*"
        )

    async def auth_email(self, uid):
        try:
            async with self.s.get(f"{SUPABASE_URL}/auth/v1/users/{urlq(uid, safe='')}",
                                  headers=self._h(), timeout=HTTP) as r:
                if r.status != 200:
                    return ""
                d = await r.json()
                return (d.get("email") or "").lower()
        except Exception:
            return ""

    async def tier_of(self, uid):
        p = await self.profile(uid) if uid else None
        return (p or {}).get("tier") or "guest"

    async def links(self, uid):
        return await self.rows(f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&select=deriv_loginid,is_primary")

    async def member(self, loginid):
        return await self.one(f"sp_members?user_id=eq.{urlq(loginid, safe='')}&select=*&limit=1")

    async def upsert_member(self, row):
        return await self.upsert("sp_members", row, "user_id")

    async def upsert_link(self, uid, loginid, primary):
        return await self.upsert("sp_deriv_links",
                                 {"user_id": uid, "deriv_loginid": loginid, "is_primary": primary},
                                 "user_id,deriv_loginid")

    async def set_active(self, loginid, active):
        return await self.update("sp_members", f"user_id=eq.{urlq(loginid, safe='')}",
                                 {"is_active": bool(active)})

    async def set_balance(self, loginid, bal):
        return await self.update("sp_members", f"user_id=eq.{urlq(loginid, safe='')}",
                                 {"balance": round(bal, 2)})

    async def set_primary(self, uid, loginid):
        u_q = urlq(uid, safe="")
        l_q = urlq(loginid, safe="")
        await self.update("sp_deriv_links", f"user_id=eq.{u_q}", {"is_primary": False})
        await self.update("sp_deriv_links", f"user_id=eq.{u_q}&deriv_loginid=eq.{l_q}",
                          {"is_primary": True})

    async def trades(self, loginid, limit=500):
        return await self.rows(f"member_trades?member_id=eq.{urlq(loginid, safe='')}"
                               f"&order=opened_at.desc&limit={limit}&select=*")

    async def trades_paged(self, loginid, since_iso=None, limit=500, offset=0):
        q = f"member_trades?member_id=eq.{urlq(loginid, safe='')}"
        if since_iso:
            s_q = urlq(since_iso, safe="")
            q += f"&or=(closed_at.gte.{s_q},opened_at.gte.{s_q})"
        q += f"&order=opened_at.desc&limit={int(limit)}&offset={int(offset)}&select=*"
        return await self.rows(q)

    async def trade_by_id(self, rid):
        return await self.one(f"member_trades?id=eq.{urlq(str(rid), safe='')}&select=*&limit=1")

    async def user_orders(self, uid, limit=50):
        return await self.rows(f"sp_orders?user_id=eq.{urlq(str(uid), safe='')}"
                               f"&order=created_at.desc&limit={limit}&select=*")


# ── CACHES ────────────────────────────────────────────────────────────
_sess_cache = {}
_tier_cache = {}
_bal_cache = {}
_jwt_cache = {}


def cache_get(d, k, ttl):
    hit = d.get(k)
    if hit and (time.time() - hit[1]) < ttl:
        return hit[0]
    return None


def cache_put(d, k, v):
    d[k] = (v, time.time())


def _jwt_cache_put(tok_hash: str, user_obj: dict):
    if len(_jwt_cache) >= MAX_JWT_CACHE:
        t = time.time()
        expired = [k for k, (_, ts) in _jwt_cache.items() if (t - ts) >= JWT_TTL]
        for k in expired:
            _jwt_cache.pop(k, None)
        while len(_jwt_cache) >= MAX_JWT_CACHE:
            oldest_k = min(_jwt_cache, key=lambda k: _jwt_cache[k][1])
            _jwt_cache.pop(oldest_k, None)
    _jwt_cache[tok_hash] = (user_obj, time.time())


def _request_jwt_hash(request) -> str:
    raw = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "").strip()
    if raw.startswith("Bearer "):
        raw = raw[7:].strip()
    return sha(raw) if raw else ""


def cache_drop(token_hash=None, uid=None, jwt_hash=None):
    if token_hash:
        _sess_cache.pop(token_hash, None)
        _bal_cache.pop(token_hash, None)
    if jwt_hash:
        _jwt_cache.pop(jwt_hash, None)
    if uid:
        _tier_cache.pop(uid, None)
        for k in [k for k, (u, _) in _jwt_cache.items() if (u or {}).get("id") == uid]:
            _jwt_cache.pop(k, None)


def cache_prune():
    t = time.time()
    for d, ttl in (
        (_sess_cache, SESS_TTL),
        (_tier_cache, TIER_TTL),
        (_bal_cache, BAL_TTL),
        (_jwt_cache, JWT_TTL),
    ):
        for k in [k for k, (_, ts) in d.items() if (t - ts) >= ttl]:
            d.pop(k, None)


# ── DERIV ─────────────────────────────────────────────────────────────
async def deriv_accounts_full(session, token):
    try:
        async with session.get(f"{DERIV_REST}/accounts",
                               headers={"Authorization": f"Bearer {token}"}, timeout=HTTP) as r:
            body = await r.text()
            if r.status == 401:
                return False, [], "token_revoked"
            if r.status != 200:
                return False, [], f"deriv_http_{r.status}: {body[:180]}"
            data = json.loads(body)
    except Exception as e:
        return False, [], f"deriv_transport: {e}"
    if isinstance(data, dict) and data.get("error"):
        return False, [], str(data["error"])[:180]
    rows = data.get("data") or data.get("accounts") or []
    if not isinstance(rows, list):
        return False, [], "deriv_bad_payload"
    out = []
    for a in rows:
        lid = str(a.get("account_id") or "")
        out.append({
            "account_id": lid,
            "balance": float(a.get("balance") or 0),
            "currency": a.get("currency", "USD"),
            "account_type": norm_acct_type(a.get("account_type", "demo"), lid),
            "status": a.get("status", "active"),
        })
    return True, out, None


async def exchange_code(session, code, verifier, redirect_uri):
    data = {
        "grant_type": "authorization_code",
        "client_id": DERIV_CLIENT_ID,
        "code": code,
        "redirect_uri": redirect_uri,
    }
    if verifier:
        data["code_verifier"] = verifier
    async with session.post(DERIV_TOKEN_URL, data=data, timeout=HTTP) as r:
        resp_data = await r.json()
        if r.status != 200:
            raise RuntimeError(resp_data.get("error_description") or resp_data.get("error") or "exchange_failed")
        return resp_data["access_token"], int(resp_data.get("expires_in", 3600))


# ── SESSION / IDENTITY ────────────────────────────────────────────────
async def supabase_user(session, auth_token):
    if not auth_token:
        return None, 401
    tok = auth_token[7:].strip() if auth_token.startswith("Bearer ") else auth_token.strip()
    if not tok:
        return None, 401
    th = sha(tok)
    cached = cache_get(_jwt_cache, th, JWT_TTL)
    if cached is not None:
        return cached, 200
    try:
        async with session.get(f"{SUPABASE_URL}/auth/v1/user", timeout=HTTP,
                               headers={"Authorization": f"Bearer {tok}",
                                        "apikey": SUPABASE_ANON_KEY or SUPABASE_KEY}) as r:
            if r.status != 200:
                return None, 401
            user = await r.json()
            if isinstance(user, dict) and user.get("id"):
                _jwt_cache_put(th, user)
            return user, 200
    except Exception:
        return None, 502


async def load_session(store: Store, request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    th = sha(auth[7:].strip())
    row = cache_get(_sess_cache, th, SESS_TTL)
    if row is None:
        row = await store.one(f"sp_sessions?token_hash=eq.{th}&select=*&limit=1")
        if not row:
            return None
        if parse_iso(row["expires_at"]) <= now():
            await store._req("DELETE", f"sp_sessions?token_hash=eq.{th}")
            return None
        cache_put(_sess_cache, th, row)

    jwt = request.headers.get("X-SP-JWT", "").strip()
    if jwt:
        user, _ = await supabase_user(store.s, jwt)
        if user:
            owner = str(row.get("sp_user_id") or "").strip()
            if owner and user.get("id") != owner:
                return None
    return row


async def tier_cached(store: Store, uid):
    if not uid:
        return "guest"
    hit = cache_get(_tier_cache, uid, TIER_TTL)
    if hit:
        return hit
    t = await store.tier_of(uid)
    cache_put(_tier_cache, uid, t)
    return t


async def identity_for(store: Store, row):
    accounts = row.get("accounts") or []
    loginid = accounts[0]["account_id"] if accounts else ""
    uid = row.get("sp_user_id")
    if not uid and loginid:
        link = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(loginid, safe='')}&select=user_id&limit=1")
        uid = (link or {}).get("user_id")
    return loginid, uid, await tier_cached(store, uid)


async def live_accounts(store: Store, row, force=False):
    if not fernet:
        return False, row.get("accounts") or [], "server_misconfigured"
    th = row["token_hash"]
    if not force:
        hit = cache_get(_bal_cache, th, BAL_TTL)
        if hit:
            return True, hit, None
    try:
        token = fernet.decrypt(row["token_enc"].encode()).decode()
    except Exception:
        return False, row.get("accounts") or [], "token_vault_mismatch"
    ok, accounts, err = await deriv_accounts_full(store.s, token)
    if not ok:
        return False, row.get("accounts") or [], err
    cache_put(_bal_cache, th, accounts)
    for a in accounts:
        lid = a["account_id"]
        if not lid:
            continue
        m = await store.member(lid)
        if m and abs(float(m.get("balance") or 0) - a["balance"]) > 0.005:
            await store.set_balance(lid, a["balance"])
    await store.update("sp_sessions", f"token_hash=eq.{th}",
                       {"accounts": accounts, "accounts_fetched_at": iso(now())})
    cache_put(_sess_cache, th, dict(row, accounts=accounts))
    return True, accounts, None


async def provision(store: Store, uid, token_enc, accounts):
    if not uid or not accounts:
        return
    tier = await tier_cached(store, uid)
    existing_links = await store.links(uid)
    cur_prim = next((l["deriv_loginid"] for l in existing_links if l.get("is_primary")), None)
    ordered = sorted(accounts, key=lambda a: 0 if a["account_id"] == cur_prim else 1)
    prim = cur_prim or (ordered[0]["account_id"] if ordered else None)
    for a in accounts:
        lid = a["account_id"]
        if not lid:
            continue
        link = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(lid, safe='')}&select=user_id&limit=1")
        if link and link.get("user_id") and link["user_id"] != uid:
            continue
        prev = await store.member(lid)
        active = bool((prev or {}).get("is_active")) and tier != "guest"
        await store.upsert_member({
            "user_id": lid,
            "deriv_token": token_enc,
            "account_type": norm_acct_type(a.get("account_type", "demo"), lid),
            "balance": a.get("balance", 0),
            "currency": a.get("currency", "USD"),
            "sp_user_id": uid,
            "is_active": active,
        })
        await store.upsert_link(uid, lid, lid == prim)


async def push_engine(session: aiohttp.ClientSession, loginid="", active=None, reload=False):
    if not CONTROL_SECRET:
        return
    payload = {"loginid": loginid}
    if active is not None:
        payload["active"] = bool(active)
    if reload:
        payload["reload"] = True
    st, res, used = await _engine_request(
        session, "POST", "/internal/member",
        json_body=payload, headers={"X-SP-CONTROL": CONTROL_SECRET}, timeout_sec=10.0,
    )
    if st != 200:
        log("WARN", "engine push failed", status=st, url=used, err=res)


def affiliate_payload():
    return {
        "affiliate_token": AFFILIATE_TOKEN,
        "oauth_signup": True,
        "signup_hint": "Create a Deriv account through SyntheticPulse to be tagged to our partner ID.",
    }


_RL_BUCKETS = {}


def _client_ip(request) -> str:
    xff = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return xff or getattr(request, "remote", None) or "unknown"


def _rate_limit_check(request):
    method = str(getattr(request, "method", "GET")).upper()
    path = str(getattr(request, "path", "/"))
    if method == "OPTIONS" or path in ("/", "/health") or path.startswith("/internal/"):
        return None
    if method == "POST" and path in ("/auth/exchange", "/api/orders", "/api/token-link"):
        bucket, limit = "strict", 15
    elif path.startswith("/api/trade/"):
        bucket, limit = "trade", 45
    elif path.startswith("/api/") or path.startswith("/auth/"):
        bucket, limit = "api", 120
    else:
        return None
    ip = _client_ip(request)
    key = f"{bucket}:{ip}"
    t = time.time()
    cutoff = t - 60.0
    if len(_RL_BUCKETS) > 5000:
        for k in list(_RL_BUCKETS.keys())[:1000]:
            _RL_BUCKETS.pop(k, None)
    arr = [ts for ts in _RL_BUCKETS.get(key, []) if ts > cutoff]
    if len(arr) >= limit:
        _RL_BUCKETS[key] = arr
        return max(1, int(60 - (t - arr[0]) + 0.99))
    arr.append(t)
    _RL_BUCKETS[key] = arr
    return None


# ── MIDDLEWARE ────────────────────────────────────────────────────────
@web.middleware
async def cors(request, handler):
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        retry_after = _rate_limit_check(request)
        if retry_after is not None:
            resp = web.json_response(
                {"error": "rate_limited", "retry_after": retry_after},
                status=429,
                headers={"Retry-After": str(retry_after)},
            )
        else:
            try:
                resp = await handler(request)
            except web.HTTPException as e:
                resp = e
            except Exception as e:
                log("ERROR", "handler exception", path=request.path, err=str(e))
                resp = web.json_response({"error": "internal_error"}, status=500)
    origin = request.headers.get("Origin", "").rstrip("/")
    allowed = [o.strip().rstrip("/") for o in ALLOWED_ORIGIN.split(",") if o.strip()]
    if request.path in ("/", "/health") and request.method in ("GET", "OPTIONS"):
        resp.headers["Access-Control-Allow-Origin"] = "*"
    elif origin in allowed:
        resp.headers["Access-Control-Allow-Origin"] = origin
    elif os.environ.get("ALLOW_LOCALHOST", "").lower() == "true" and (
        origin.startswith("http://localhost") or origin.startswith("http://127.0.0.1")
    ):
        resp.headers["Access-Control-Allow-Origin"] = origin
    else:
        resp.headers["Access-Control-Allow-Origin"] = allowed[0] if allowed else "*"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-SP-User-Id, X-SP-JWT, X-SP-CONTROL"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Vary"] = "Origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def entitled(tier):
    return tier in ("test", "operator", "institution")


def _jwt_aal(auth_token: str) -> str:
    tok = (auth_token or "").strip()
    if tok.startswith("Bearer "):
        tok = tok[7:].strip()
    parts = tok.split(".")
    if len(parts) < 2:
        return "aal1"
    try:
        seg = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
        claims = json.loads(base64.urlsafe_b64decode(seg.encode()).decode())
        return str(claims.get("aal") or "aal1").lower()
    except Exception:
        return "aal1"


def _user_has_verified_mfa(user: dict) -> bool:
    for f in (user or {}).get("factors") or []:
        if isinstance(f, dict) and str(f.get("status") or "").lower() == "verified":
            return True
    return False


def is_email_confirmed(user: dict) -> bool:
    u = user or {}
    return bool(u.get("email_confirmed_at") or u.get("confirmed_at"))


def is_admin_user(user: dict, prof: dict = None) -> bool:
    if not is_email_confirmed(user):
        return False
    email = ((user or {}).get("email") or "").strip().lower()
    if ADMIN_EMAILS:
        return bool(email and email in ADMIN_EMAILS)
    return bool((prof or {}).get("is_admin"))


def _calc_stacked_expiry(current_exp_raw, plan: str):
    days = PLAN_DAYS.get(plan)
    if not days:
        return None
    cur = now()
    base = cur
    if current_exp_raw:
        try:
            parsed = parse_iso(current_exp_raw)
            if parsed > cur:
                base = parsed
        except Exception:
            pass
    return base + timedelta(days=days)


async def compute_subscription(store: Store, uid: str, prof: dict = None) -> dict:
    if not uid:
        return {"tier": "guest", "expires_at": None, "hours_left": None,
                "expiring_soon": False, "expired": False, "lifetime": False}
    prof = prof or (await store.safe_profile_select(uid)) or {}
    tier = (prof.get("tier") or "guest").lower()
    if tier == "institution":
        return {"tier": "institution", "expires_at": None, "hours_left": None,
                "expiring_soon": False, "expired": False, "lifetime": True}
    if tier not in ("test", "operator"):
        return {"tier": "guest", "expires_at": None, "hours_left": None,
                "expiring_soon": False, "expired": False, "lifetime": False}

    exp_dt = None
    raw_exp = prof.get("tier_expires_at")
    if raw_exp:
        try:
            exp_dt = parse_iso(raw_exp)
        except Exception:
            exp_dt = None

    if exp_dt is None:
        try:
            orders = await store.approved_orders(uid)
        except Exception:
            orders = []
        for o in orders:
            days = PLAN_DAYS.get((o.get("plan") or "").lower())
            if not days:
                continue
            ts_raw = o.get("approved_at") or o.get("created_at")
            try:
                base = parse_iso(ts_raw) if ts_raw else now()
            except Exception:
                base = now()
            if exp_dt and exp_dt > base:
                base = exp_dt
            exp_dt = base + timedelta(days=days)

    if exp_dt is None:
        return {"tier": tier, "expires_at": None, "hours_left": None,
                "expiring_soon": False, "expired": False, "lifetime": False}

    secs_left = (exp_dt - now()).total_seconds()
    if secs_left <= 0:
        await store.safe_update_profile_expiry(uid, "guest", iso(exp_dt))
        for l in await store.links(uid):
            lid = l.get("deriv_loginid")
            if lid:
                await store.set_active(lid, False)
                asyncio.create_task(push_engine(store.s, lid, active=False, reload=True))
        cache_drop(uid=uid)
        log("WARN", "seat expired auto-demoted", uid=uid, prev_tier=tier, expired_at=iso(exp_dt))
        asyncio.create_task(send_tg_alert(
            store.s, f"SyntheticPulse Seat Expired: user {uid} ({tier}) demoted to guest."
        ))
        return {"tier": "guest", "expires_at": iso(exp_dt), "hours_left": 0.0,
                "expiring_soon": False, "expired": True, "lifetime": False}

    hours_left = round(secs_left / 3600.0, 1)
    return {
        "tier": tier,
        "expires_at": iso(exp_dt),
        "hours_left": hours_left,
        "expiring_soon": secs_left <= 48 * 3600,
        "expired": False,
        "lifetime": False,
    }


# ── HANDLERS ──────────────────────────────────────────────────────────
async def health_handler(_):
    return web.json_response({"status": "ok", "service": "sp-auth", "version": "5.1", "engine_compat": "7.1", "one_pos_per_symbol_engine": True, "warm": True})


async def claim_accounts_for_user(store: Store, uid: str, accounts: list):
    lids = [a["account_id"] for a in accounts if LOGINID_RE.fullmatch(a.get("account_id") or "")]
    if uid and lids:
        inlist = ",".join(f'"{x}"' for x in lids)
        existing = await store.rows(f"sp_deriv_links?deriv_loginid=in.({inlist})&select=user_id")
        owners = {x.get("user_id") for x in existing if x.get("user_id")}
        if owners and uid not in owners:
            my_email = await store.auth_email(uid)
            same_human = bool(my_email) and all((await store.auth_email(o)) == my_email for o in owners)
            if same_human:
                for o in owners:
                    o_q = urlq(o, safe="")
                    await store._req("PATCH", f"sp_deriv_links?user_id=eq.{o_q}", {"user_id": uid})
                    await store._req("PATCH", f"sp_members?sp_user_id=eq.{o_q}", {"sp_user_id": uid})
                    await store._req("PATCH", f"sp_sessions?sp_user_id=eq.{o_q}", {"sp_user_id": uid})
                    cache_drop(uid=o)
                cache_drop(uid=uid)
            else:
                return lids, web.json_response({
                    "linked": False,
                    "reason": "accounts_linked_elsewhere",
                    "detail": "These Deriv accounts belong to another SyntheticPulse user. Sign in as that user, use a different Deriv account, or link with a Deriv token.",
                }, status=409)
    return lids, None


async def exchange_handler(request):
    if not fernet:
        return web.json_response({"error": "server_misconfigured", "detail": "VAULT_KEY missing"}, status=500)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    
    code = (body.get("code") or "").strip()
    verifier = (body.get("code_verifier") or "").strip()
    redirect_uri = (body.get("redirect_uri") or DEFAULT_REDIRECT).strip()
    if redirect_uri not in ALLOWED_REDIRECTS:
        return web.json_response({"error": "invalid_redirect_uri"}, status=400)

    if not code or not verifier:
        return web.json_response({"error": "missing_code_or_verifier"}, status=400)

    session = request.app["http"]
    store = Store(session)

    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    user, auth_status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "signin_required" if auth_status == 401 else "auth_unreachable"}, status=auth_status)
    uid = user.get("id")

    try:
        token, expires_in = await exchange_code(session, code, verifier, redirect_uri)
    except Exception as e:
        return web.json_response({"error": "exchange_failed", "detail": str(e)[:240]}, status=400)

    ok, accounts, err = await deriv_accounts_full(session, token)
    if not ok:
        log("WARN", "deriv unreachable during link", err=err)
        return web.json_response({"error": "deriv_unreachable", "detail": err, "linked": False}, status=502)
    if not accounts:
        log("INFO", "no deriv account for this login")
        return web.json_response(dict({"linked": False, "reason": "no_deriv_account"}, **affiliate_payload()))

    lids, conflict = await claim_accounts_for_user(store, uid, accounts)
    if conflict:
        return conflict

    session_token = secrets.token_urlsafe(32)
    expires_at = now() + timedelta(seconds=max(300, expires_in))
    token_enc = fernet.encrypt(token.encode()).decode()
    row = {
        "token_hash": sha(session_token),
        "token_enc": token_enc,
        "expires_at": iso(expires_at),
        "accounts": accounts,
        "accounts_fetched_at": iso(now()),
    }
    if uid:
        row["sp_user_id"] = uid
    await store.insert("sp_sessions", row)
    await provision(store, uid, token_enc, accounts)
    for lid in lids:
        asyncio.create_task(push_engine(session, lid, reload=True))
    tier = await tier_cached(store, uid)
    log("INFO", "linked", accounts=len(accounts), tier=tier)
    return web.json_response({
        "linked": True,
        "session": session_token,
        "expires_at": iso(expires_at),
        "accounts": accounts,
        "user_id": accounts[0]["account_id"],
        "tier": tier,
    })


async def me_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    return web.json_response({
        "user_id": loginid, "sp_user_id": uid, "tier": tier,
        "accounts": row.get("accounts") or [], "expires_at": row["expires_at"],
    })


async def accounts_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    force = request.query.get("fresh") == "1"
    ok, accounts, err = await live_accounts(store, row, force=force)
    uid = row.get("sp_user_id") or ""
    if ok and uid:
        await provision(store, uid, row["token_enc"], accounts)
    links = await store.links(uid) if uid else []
    return web.json_response({
        "linked": bool(ok and accounts),
        "deriv_reachable": ok,
        "error": err,
        "accounts": accounts,
        "links": links,
        "tier": await tier_cached(store, uid),
        "fetched_at": iso(now()),
        **({} if accounts else affiliate_payload()),
    })


async def profile_handler(request):
    session = request.app["http"]
    user, status = await supabase_user(session, request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "no_session" if status == 401 else "auth_unreachable"}, status=status)
    store = Store(session)
    uid = user.get("id")
    email = user.get("email") or ""
    prof = await store.safe_profile_select(uid) or {}
    sub = await compute_subscription(store, uid, prof)
    links = await store.links(uid)
    sess = await store.one(f"sp_sessions?sp_user_id=eq.{urlq(uid, safe='')}&order=expires_at.desc&limit=1")
    reachable, linked = True, False
    if sess and parse_iso(sess["expires_at"]) > now():
        ok, accounts, _ = await live_accounts(store, sess)
        reachable = ok
        linked = bool(ok and accounts)
        if ok and accounts:
            await provision(store, uid, sess["token_enc"], accounts)
            links = await store.links(uid)
    auth_hdr = request.headers.get("Authorization", "")
    return web.json_response({
        "id": uid, "email": email,
        "display_name": prof.get("display_name") or email,
        "tier": sub["tier"],
        "subscription": sub,
        "is_admin": is_admin_user(user, prof),
        "email_verified": is_email_confirmed(user),
        "mfa_enabled": _user_has_verified_mfa(user),
        "aal": _jwt_aal(auth_hdr),
        "links": links, "linked": linked,
        "deriv_reachable": reachable,
        **({} if linked else affiliate_payload()),
    })


async def private_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {
        "tier": tier, "expires_at": None, "hours_left": None,
        "expiring_soon": False, "expired": False, "lifetime": tier == "institution",
    }
    tier = sub["tier"]
    ok, accounts, err = await live_accounts(store, row)
    if ok and uid:
        await provision(store, uid, row["token_enc"], accounts)
    prim = None
    if uid:
        links = await store.links(uid)
        prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None)
    loginid = prim or loginid
    member = await store.member(loginid) if loginid else None
    if member is None and loginid:
        acc = next((a for a in accounts if a["account_id"] == loginid), None)
        if acc:
            member = {
                "user_id": loginid, "balance": acc["balance"],
                "currency": acc["currency"], "account_type": acc["account_type"],
                "is_active": False, "risk_pct": 1.0, "max_positions": 1,
                "daily_loss_limit": 5.0, "daily_pnl": 0.0,
            }
    if member:
        member.pop("deriv_token", None)
    include_trades = request.query.get("include_trades", "1") != "0"
    try:
        tlim = min(500, max(0, int(request.query.get("trades_limit", "60"))))
    except ValueError:
        tlim = 60
    trades = (await store.trades(loginid, tlim)) if (loginid and include_trades and tlim > 0) else []
    return web.json_response({
        "member": member, "trades": trades, "tier": tier,
        "subscription": sub,
        "loginid": loginid, "deriv_reachable": ok, "error": err,
        "can_trade": entitled(tier) and not sub.get("expired"),
        "fetched_at": iso(now()),
    })


async def trade_control_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    tier = sub["tier"]
    if sub.get("expired") or not entitled(tier):
        return web.json_response({"error": "seat_expired" if sub.get("expired") else "not_entitled", "tier": tier}, status=403)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    action = (body.get("action") or "").lower()
    if action in ("stop", "halt", "pause"):
        active = False
    elif action in ("start", "resume", "restart"):
        active = True
    else:
        return web.json_response({"error": "unknown_action"}, status=400)
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not target:
        return web.json_response({"error": "member_not_provisioned"}, status=409)
    await store.set_active(target, active)
    asyncio.create_task(push_engine(session, target, active=active, reload=True))
    member = await store.member(target)
    if member:
        member.pop("deriv_token", None)
    return web.json_response({
        "running": active, "scope": "member",
        "loginid": target, "member": member, "tier": tier,
    })


async def trade_switch_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    _, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    tier = sub["tier"]
    if sub.get("expired") or not entitled(tier):
        return web.json_response({"error": "seat_expired" if sub.get("expired") else "not_entitled"}, status=403)
    if not uid:
        return web.json_response({"error": "not_linked"}, status=409)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    target = (body.get("loginid") or "").strip()
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "invalid_loginid"}, status=400)
    owned = await store.one(
        f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&deriv_loginid=eq.{urlq(target, safe='')}&select=deriv_loginid&limit=1"
    )
    if not owned:
        return web.json_response({"error": "not_linked"}, status=403)
    await store.set_primary(uid, target)
    for l in await store.links(uid):
        await store.set_active(l["deriv_loginid"], False)
        asyncio.create_task(push_engine(session, l["deriv_loginid"], active=False, reload=True))
    return web.json_response({"ok": True, "primary": target, "running": False})


async def trade_risk_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    tier = sub["tier"]
    if sub.get("expired") or not entitled(tier):
        return web.json_response({"error": "seat_expired" if sub.get("expired") else "not_entitled"}, status=403)
    try:
        body = await request.json()
        rp = min(10.0, max(0.1, float(body.get("risk_pct", 1))))
        rm = min(5, max(1, int(body.get("max_positions", 1))))  # engine v7.1 enforces max 1 open pos per symbol
        rd = min(30.0, max(1.0, float(body.get("daily_loss_limit", 5))))
    except (ValueError, TypeError, Exception):
        return web.json_response({"error": "bad_request"}, status=400)
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not target:
        return web.json_response({"error": "no_account"}, status=409)
    await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}",
                       {"risk_pct": rp, "max_positions": rm, "daily_loss_limit": rd})
    asyncio.create_task(push_engine(session, target, reload=True))
    return web.json_response({
        "ok": True, "risk_pct": rp, "max_positions": rm, "daily_loss_limit": rd,
    })


async def trade_close_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    if not entitled(tier):
        return web.json_response({"error": "not_entitled"}, status=403)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)

    trade_id = body.get("trade_id")
    if not trade_id:
        return web.json_response({"error": "missing_trade_id"}, status=400)

    trade = await store.trade_by_id(trade_id)
    if not trade or trade.get("status") != "open":
        return web.json_response({"error": "trade_not_open"}, status=404)

    links = await store.links(uid) if uid else []
    my_ids = {l["deriv_loginid"] for l in links}
    if loginid:
        my_ids.add(loginid)
    if trade.get("member_id") not in my_ids:
        return web.json_response({"error": "unauthorized"}, status=403)

    if not CONTROL_SECRET:
        return web.json_response({"error": "server_misconfigured"}, status=500)

    st, res, used = await _engine_request(
        session, "POST", "/internal/close",
        json_body={"trade_id": trade["id"], "loginid": trade["member_id"]},
        headers={"X-SP-CONTROL": CONTROL_SECRET},
        timeout_sec=18.0,
    )
    if st != 200:
        log("WARN", "manual close proxy failed", status=st, url=used, res=res)
        return web.json_response(res, status=st)
    return web.json_response({"ok": True, "trade_id": trade_id, "pnl": res.get("pnl")})


def _since_iso_for_range(rng: str):
    r = (rng or "all").strip().lower()
    t = now()
    if r in ("today", "1d"):
        return iso(t.replace(hour=0, minute=0, second=0, microsecond=0))
    if r in ("week", "7d"):
        return iso(t - timedelta(days=7))
    if r in ("month", "30d"):
        return iso(t - timedelta(days=30))
    if r in ("quarter", "90d"):
        return iso(t - timedelta(days=90))
    return None


async def trade_history_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, _ = await identity_for(store, row)
    if uid:
        links = await store.links(uid)
        prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None)
        loginid = prim or loginid
    paged = request.query.get("paged", "") in ("1", "true", "yes")
    if not loginid:
        return web.json_response({"trades": [], "has_more": False, "offset": 0, "limit": 0, "loginid": ""} if paged else [])
    rng = request.query.get("range", "all")
    try:
        limit = min(500, max(1, int(request.query.get("limit", "500"))))
    except ValueError:
        limit = 500
    try:
        offset = max(0, int(request.query.get("offset", "0")))
    except ValueError:
        offset = 0
    since_iso = _since_iso_for_range(rng)
    rows = await store.trades_paged(loginid, since_iso=since_iso, limit=limit + 1, offset=offset)
    has_more = len(rows) > limit
    rows = rows[:limit]
    if paged:
        return web.json_response({
            "trades": rows,
            "has_more": has_more,
            "offset": offset,
            "limit": limit,
            "loginid": loginid,
        })
    return web.json_response(rows)


async def create_order_handler(request):
    session = request.app["http"]
    store = Store(session)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)

    plan = (body.get("plan") or "").strip().lower()
    method = (body.get("method") or "crypto").strip().lower()
    contact = (body.get("contact") or "").strip()
    txid = (body.get("txid") or "").strip()
    if method == "card":
        return web.json_response({
            "error": "card_disabled",
            "detail": f"Card checkout has been retired. Pay via USDT (TRC20) or Airtel Money (Merchant Code {AIRTEL_MERCHANT_CODE}).",
        }, status=400)
    if plan not in PLAN_PRICES or method not in ("crypto", "airtel") or not contact:
        return web.json_response({"error": "invalid_order_fields"}, status=400)
    if not txid:
        return web.json_response({
            "error": "missing_txid",
            "detail": "Transaction ID is required as proof of payment.",
        }, status=400)
    if method == "airtel":
        if not AIRTEL_TXID_RE.fullmatch(txid):
            return web.json_response({
                "error": "invalid_txid",
                "detail": "Enter a valid Airtel Money Transaction ID (5-64 letters, numbers, dots, or hyphens, no spaces).",
            }, status=400)
    else:
        if len(txid) > 128 or any(ch.isspace() for ch in txid):
            return web.json_response({"error": "invalid_txid"}, status=400)
        if re.fullmatch(r"[0-9a-fA-F]{64}", txid):
            txid = txid.lower()

    uid = None
    user_email = ""
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    if jwt:
        user, _ = await supabase_user(session, jwt)
        if user:
            uid = user.get("id")
            user_email = user.get("email") or ""

    if not uid:
        return web.json_response({"error": "signin_required", "detail": "Sign in before checkout."}, status=401)

    dup = await store.one(
        f"sp_orders?txid=eq.{urlq(txid, safe='')}&status=in.(pending,approved)&select=id&limit=1"
    )
    if dup:
        return web.json_response({"error": "duplicate_txid"}, status=409)

    price = PLAN_PRICES[plan]
    duration_days = PLAN_DAYS.get(plan)
    code = f"SP-{secrets.token_hex(3).upper()}"
    network = f"AIRTEL:{AIRTEL_MERCHANT_CODE}" if method == "airtel" else "TRC20"
    row = {
        "user_id": uid,
        "code": code,
        "plan": plan,
        "price": price,
        "amount_usdt": price if method == "crypto" else 0,
        "method": method,
        "network": network,
        "txid": txid,
        "contact": contact[:120],
        "status": "pending",
    }
    try:
        await store.insert("sp_orders", dict(row, duration_days=duration_days))
    except Exception:
        await store.insert("sp_orders", row)
    log("ORDER", "created", code=code, plan=plan, method=method, network=network, duration_days=duration_days, uid=uid)
    if method == "airtel":
        tg_msg = (
            f"New Airtel Money Order {code}\n"
            f"Merchant Code: {AIRTEL_MERCHANT_CODE}\n"
            f"Plan: {plan} (${price} / {duration_days or 'Lifetime'}d)\n"
            f"User: {user_email or uid}\n"
            f"Contact: {contact[:80]}\n"
            f"Proof TXID: {txid}"
        )
    else:
        tg_msg = (
            f"New USDT Order {code}\nPlan: {plan} (${price} / {duration_days or 'Lifetime'}d)\n"
            f"User: {user_email or uid}\nTXID: {txid}"
        )
    asyncio.create_task(send_tg_alert(session, tg_msg))
    return web.json_response({
        "ok": True,
        "code": code,
        "plan": plan,
        "price": price,
        "method": method,
        "network": network,
        "merchant_code": AIRTEL_MERCHANT_CODE if method == "airtel" else None,
        "duration_days": duration_days,
        "status": "pending",
    })


async def list_orders_handler(request):
    session = request.app["http"]
    store = Store(session)
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "unauthorized"}, status=status)
    orders = await store.user_orders(user["id"])
    return web.json_response(orders)


async def mark_paid_order_handler(_request):
    return web.json_response({
        "error": "card_disabled",
        "detail": "Card payments are disabled. Crypto USDT orders verify automatically on-chain.",
    }, status=410)


# ── ADMIN CONSOLE HANDLERS ────────────────────────────────────────────
async def _require_admin(request):
    session = request.app["http"]
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return None, None, None, web.json_response({"error": "unauthorized"}, status=status)
    store = Store(session)
    uid = user.get("id")
    prof = await store.safe_profile_select(uid) or {}
    if not is_admin_user(user, prof):
        return None, None, None, web.json_response({"error": "forbidden"}, status=403)
    if _user_has_verified_mfa(user) and _jwt_aal(jwt) != "aal2":
        return None, None, None, web.json_response({
            "error": "mfa_required",
            "detail": "Verify your 2FA code to use admin controls.",
        }, status=403)
    return store, user, prof, None


async def admin_overview_handler(request):
    store, _, _, err = await _require_admin(request)
    if err:
        return err
    session = request.app["http"]
    async def _fetch_profiles():
        try:
            return await store.rows("sp_profiles?limit=500&select=id,tier,display_name,tier_expires_at,is_admin")
        except Exception:
            return await store.rows("sp_profiles?limit=500&select=id,tier,display_name")

    orders_task = store.rows("sp_orders?order=created_at.desc&limit=200&select=*")
    members_task = store.rows("sp_members?order=user_id.asc&limit=500&select=user_id,sp_user_id,account_type,balance,currency,is_active,risk_pct,max_positions,daily_loss_limit,daily_pnl")
    profiles_task = _fetch_profiles()

    async def _fetch_engine():
        st, data, used = await _engine_request(session, "GET", "/health", timeout_sec=8.0)
        if st == 200 and isinstance(data, dict) and "running" in data:
            return {"health": data, "bot_url": used}
        return {"error": data.get("detail") or data.get("error") or f"HTTP {st}", "bot_url": used}

    orders, raw_members, raw_profiles, eng = await asyncio.gather(
        orders_task, members_task, profiles_task, _fetch_engine(), return_exceptions=True
    )
    if isinstance(orders, Exception):
        orders = []
    if isinstance(raw_members, Exception):
        raw_members = []
    if isinstance(raw_profiles, Exception):
        raw_profiles = []
    if isinstance(eng, Exception):
        eng = {}

    prof_map = {str(p.get("id") or ""): p for p in raw_profiles if p.get("id")}
    members_clean = []
    for m in raw_members:
        row = dict(m)
        row.pop("deriv_token", None)
        p = prof_map.get(str(row.get("sp_user_id") or "")) or {}
        row["tier"] = p.get("tier") or "guest"
        row["tier_expires_at"] = p.get("tier_expires_at")
        row["display_name"] = p.get("display_name") or ""
        members_clean.append(row)

    approved_rev = sum(float(o.get("price") or 0) for o in orders if o.get("status") == "approved")
    pending_cnt = sum(1 for o in orders if o.get("status") in ("pending", "paid"))
    active_seats = sum(1 for p in raw_profiles if (p.get("tier") or "guest") in ("test", "operator", "institution"))
    return web.json_response({
        "engine": eng.get("health") or {"running": None},
        "engine_error": eng.get("error"),
        "bot_url": eng.get("bot_url") or BOT_URL,
        "kpis": {
            "active_seats": active_seats,
            "pending_orders": pending_cnt,
            "approved_revenue_usdt": round(approved_rev, 2),
            "members_total": len(members_clean),
            "members_active": sum(1 for m in members_clean if m.get("is_active")),
        },
        "orders": orders,
        "members": members_clean,
        "fetched_at": iso(now()),
    })


async def admin_approve_order_handler(request):
    store, admin_user, _, err = await _require_admin(request)
    if err:
        return err
    session = request.app["http"]
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    oid = body.get("order_id")
    if not oid:
        return web.json_response({"error": "missing_order_id"}, status=400)
    order = await store.one(f"sp_orders?id=eq.{urlq(str(oid), safe='')}&select=*&limit=1")
    if not order:
        return web.json_response({"error": "order_not_found"}, status=404)
    if order.get("status") == "approved":
        return web.json_response({"ok": True, "already_approved": True, "order": order})

    uid = str(order.get("user_id") or "").strip()
    plan = (order.get("plan") or "test").lower()
    tier = plan if plan in PLAN_PRICES else "test"
    txid = (body.get("txid") or order.get("txid") or "").strip()
    prof = await store.safe_profile_select(uid) or {}
    exp_dt = _calc_stacked_expiry(prof.get("tier_expires_at"), plan)
    exp_iso = iso(exp_dt) if exp_dt else None

    approved_ok = False
    try:
        async with session.post(f"{SUPABASE_URL}/rest/v1/rpc/sp_approve_order", json={
            "p_order_id": oid,
            "p_txid": txid,
            "p_tier": tier,
        }, headers=store._h(), timeout=HTTP) as r:
            approved_ok = r.status in (200, 204)
            if approved_ok and uid and exp_iso is not None:
                await store.safe_update_profile_expiry(uid, tier, exp_iso)
    except Exception:
        approved_ok = False

    if not approved_ok:
        await store.update("sp_orders", f"id=eq.{urlq(str(oid), safe='')}", {
            "status": "approved",
            "txid": txid or None,
            "approved_at": iso(now()),
            **({"expires_at": exp_iso} if exp_iso else {}),
        })
        if uid:
            await store.safe_update_profile_expiry(uid, tier, exp_iso)

    if uid:
        cache_drop(uid=uid)
        for l in await store.links(uid):
            if l.get("deriv_loginid"):
                asyncio.create_task(push_engine(session, l["deriv_loginid"], reload=True))
    log("ADMIN", "order approved", order_id=oid, code=order.get("code"), tier=tier,
        expires_at=exp_iso, by=admin_user.get("email"))
    asyncio.create_task(send_tg_alert(
        session, f"Admin Approved {order.get('code')} -> {tier} (expires {exp_iso or 'never'}) by {admin_user.get('email')}"
    ))
    return web.json_response({"ok": True, "tier": tier, "expires_at": exp_iso})


async def admin_reject_order_handler(request):
    store, admin_user, _, err = await _require_admin(request)
    if err:
        return err
    session = request.app["http"]
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    oid = body.get("order_id")
    if not oid:
        return web.json_response({"error": "missing_order_id"}, status=400)
    order = await store.one(f"sp_orders?id=eq.{urlq(str(oid), safe='')}&select=*&limit=1")
    if not order:
        return web.json_response({"error": "order_not_found"}, status=404)
    await store.update("sp_orders", f"id=eq.{urlq(str(oid), safe='')}", {"status": "rejected"})
    log("ADMIN", "order rejected", order_id=oid, code=order.get("code"), by=admin_user.get("email"))
    asyncio.create_task(send_tg_alert(
        session, f"Admin Rejected Order {order.get('code')} by {admin_user.get('email')}"
    ))
    return web.json_response({"ok": True})


async def admin_engine_handler(request):
    _, admin_user, _, err = await _require_admin(request)
    if err:
        return err
    session = request.app["http"]
    if not CONTROL_SECRET:
        return web.json_response({"error": "server_misconfigured"}, status=500)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    action = (body.get("action") or "").lower()
    if action not in ("start", "stop", "resume", "halt"):
        return web.json_response({"error": "invalid_action"}, status=400)
    st, res, used = await _engine_request(
        session, "POST", "/control",
        json_body={"action": action},
        headers={"X-SP-CONTROL": CONTROL_SECRET},
        timeout_sec=15.0,
    )
    if st != 200:
        log("WARN", "admin engine command failed", action=action, status=st, url=used, res=res)
        return web.json_response(res, status=st)
    asyncio.create_task(send_tg_alert(
        session, f"Admin Maintenance Switch {action.upper()} by {admin_user.get('email')} -> running={res.get('running')}"
    ))
    return web.json_response(res)


async def admin_member_handler(request):
    store, admin_user, _, err = await _require_admin(request)
    if err:
        return err
    session = request.app["http"]
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    lid = (body.get("loginid") or "").strip()
    if not LOGINID_RE.fullmatch(lid):
        return web.json_response({"error": "invalid_loginid"}, status=400)
    active = bool(body.get("active"))
    await store.set_active(lid, active)
    asyncio.create_task(push_engine(session, lid, active=active, reload=True))
    asyncio.create_task(send_tg_alert(
        session, f"Admin Member {lid} -> active={active} by {admin_user.get('email')}"
    ))
    return web.json_response({"ok": True, "loginid": lid, "active": active})


async def logout_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    _, uid, _ = await identity_for(store, row)
    lids = {a["account_id"] for a in (row.get("accounts") or []) if a.get("account_id")}
    if uid:
        for l in await store.links(uid):
            lids.add(l["deriv_loginid"])
    for lid in lids:
        await store.set_active(lid, False)
        asyncio.create_task(push_engine(session, lid, active=False))
    await store._req("DELETE", f"sp_sessions?token_hash=eq.{row['token_hash']}")
    cache_drop(token_hash=row["token_hash"], uid=uid, jwt_hash=_request_jwt_hash(request))
    return web.json_response({"ok": True})


async def internal_refresh_handler(request):
    if not CONTROL_SECRET or request.headers.get("X-SP-CONTROL") != CONTROL_SECRET:
        return web.json_response({"error": "unauthorized"}, status=401)
    try:
        body = await request.json()
    except Exception:
        body = {}
    cache_drop(uid=body.get("uid"))
    _bal_cache.clear()
    return web.json_response({"ok": True})


async def link_revoke_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    loginid, uid = "", None
    if row:
        loginid, uid, _ = await identity_for(store, row)
    else:
        jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
        user, status = await supabase_user(session, jwt)
        if not user:
            return web.json_response({"error": "no_session"}, status=status)
        uid = user.get("id")
    if uid:
        for l in await store.links(uid):
            lid = l["deriv_loginid"]
            await store.set_active(lid, False)
            await store.update("sp_members", f"user_id=eq.{urlq(lid, safe='')}", {"deriv_token": ""})
            asyncio.create_task(push_engine(session, lid, active=False, reload=True))
            await store._req("DELETE",
                             f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&deriv_loginid=eq.{urlq(lid, safe='')}")
        await store._req("DELETE", f"sp_sessions?sp_user_id=eq.{urlq(uid, safe='')}")
    if row:
        await store._req("DELETE", f"sp_sessions?token_hash=eq.{row['token_hash']}")
        cache_drop(token_hash=row["token_hash"], uid=uid, jwt_hash=_request_jwt_hash(request))
    else:
        cache_drop(uid=uid, jwt_hash=_request_jwt_hash(request))
    log("INFO", "link revoked", uid=uid, loginid=loginid)
    return web.json_response({"ok": True})


async def token_link_handler(request):
    if not fernet:
        return web.json_response({"error": "server_misconfigured"}, status=500)
    session = request.app["http"]
    store = Store(session)
    
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "unauthorized"}, status=status)
    uid = user.get("id")

    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
        
    token = (body.get("token") or "").strip()
    if not token or len(token) > 256 or any(ch.isspace() for ch in token):
        return web.json_response({"error": "invalid_token", "detail": "Enter a valid Deriv token with no spaces."}, status=400)

    # Verify token against Deriv REST API
    ok, accounts, err = await deriv_accounts_full(session, token)
    if not ok or not accounts:
        return web.json_response({"error": "deriv_invalid_token", "detail": err or "No accounts found"}, status=400)

    lids, conflict = await claim_accounts_for_user(store, uid, accounts)
    if conflict:
        return conflict

    token_enc = fernet.encrypt(token.encode()).decode()
    session_token = secrets.token_urlsafe(32)
    expires_at = now() + timedelta(days=30)

    row = {
        "token_hash": sha(session_token),
        "token_enc": token_enc,
        "expires_at": iso(expires_at),
        "accounts": accounts,
        "accounts_fetched_at": iso(now()),
        "sp_user_id": uid,
    }
    await store.insert("sp_sessions", row)
    await provision(store, uid, token_enc, accounts)

    for lid in lids:
        asyncio.create_task(push_engine(session, lid, reload=True))

    tier = await tier_cached(store, uid)
    log("INFO", "token linked directly", uid=uid, accounts=len(accounts), tier=tier)
    return web.json_response({
        "linked": True,
        "session": session_token,
        "expires_at": iso(expires_at),
        "accounts": accounts,
        "user_id": accounts[0]["account_id"],
        "tier": tier,
    })


async def session_gc_loop(app):
    store = Store(app["http"])
    while True:
        try:
            cache_prune()
            await store._req("DELETE", f"sp_sessions?expires_at=lt.{urlq(iso(now()), safe='')}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log("WARN", "session gc error", err=str(e))
        await asyncio.sleep(3600)


async def on_startup(app):
    connector = aiohttp.TCPConnector(limit=120, limit_per_host=40, ttl_dns_cache=300)
    app["http"] = aiohttp.ClientSession(connector=connector)
    app["gc_task"] = asyncio.create_task(session_gc_loop(app))


async def on_cleanup(app):
    t = app.get("gc_task")
    if t:
        t.cancel()
        await asyncio.gather(t, return_exceptions=True)
    await app["http"].close()


def make_app():
    app = web.Application(middlewares=[cors])
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_get("/", health_handler)
    app.router.add_get("/health", health_handler)
    app.router.add_post("/auth/exchange", exchange_handler)
    app.router.add_post("/auth/logout", logout_handler)
    app.router.add_get("/api/me", me_handler)
    app.router.add_get("/api/accounts", accounts_handler)
    app.router.add_get("/api/profile", profile_handler)
    app.router.add_get("/api/private", private_handler)
    app.router.add_post("/api/trade/control", trade_control_handler)
    app.router.add_post("/api/trade/switch", trade_switch_handler)
    app.router.add_post("/api/trade/risk", trade_risk_handler)
    app.router.add_post("/api/trade/close", trade_close_handler)
    app.router.add_get("/api/trade/history", trade_history_handler)
    app.router.add_post("/api/orders", create_order_handler)
    app.router.add_get("/api/orders", list_orders_handler)
    app.router.add_post("/api/orders/mark-paid", mark_paid_order_handler)
    app.router.add_post("/internal/refresh", internal_refresh_handler)
    app.router.add_post("/api/link/revoke", link_revoke_handler)
    app.router.add_post("/api/token-link", token_link_handler)
    app.router.add_get("/api/admin/overview", admin_overview_handler)
    app.router.add_post("/api/admin/orders/approve", admin_approve_order_handler)
    app.router.add_post("/api/admin/orders/reject", admin_reject_order_handler)
    app.router.add_post("/api/admin/engine", admin_engine_handler)
    app.router.add_post("/api/admin/member", admin_member_handler)
    app.router.add_route("OPTIONS", "/{tail:.*}", health_handler)
    return app


if __name__ == "__main__":
    log("BOOT", "sp-auth v5.1", engine_compat="7.1", port=PORT, client_id=DERIV_CLIENT_ID)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, print=None)
