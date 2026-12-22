#!/usr/bin/env python3
"""
SyntheticPulse - Auth & Identity Bridge v4.2 (500+ Scale)
Cryptographically verified Supabase JWT auth (hashed TTL cache), manual trade close bridge,
server-side order creation & owner-scoped tracking, 30% daily loss limit, and full trade history.
"""
import asyncio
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
BOT_URL           = os.environ.get("BOT_URL", "https://sp-engine.onrender.com").rstrip("/")
CONTROL_SECRET    = os.environ.get("CONTROL_SECRET", "")
AFFILIATE_TOKEN   = os.environ.get("DERIV_AFFILIATE", "HVVJVPTMA2MA")
PORT              = int(os.environ.get("PORT", "10000"))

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
PLAN_PRICES = {"test": 5, "operator": 40, "institution": 100}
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
        return await self.one(f"sp_profiles?id=eq.{urlq(uid, safe='')}&select=id,tier,display_name&limit=1")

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
    try:
        async with session.post(f"{BOT_URL}/internal/member", json=payload,
                                headers={"X-SP-CONTROL": CONTROL_SECRET},
                                timeout=aiohttp.ClientTimeout(total=8)):
            pass
    except Exception as e:
        log("WARN", "engine push failed", err=str(e))


def affiliate_payload():
    return {
        "affiliate_token": AFFILIATE_TOKEN,
        "oauth_signup": True,
        "signup_hint": "Create a Deriv account through SyntheticPulse to be tagged to our partner ID.",
    }


# ── MIDDLEWARE ────────────────────────────────────────────────────────
@web.middleware
async def cors(request, handler):
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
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


# ── HANDLERS ──────────────────────────────────────────────────────────
async def health_handler(_):
    return web.json_response({"status": "ok", "service": "sp-auth", "version": "4.2", "warm": True})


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
    prof = await store.profile(uid) or {}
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
    return web.json_response({
        "id": uid, "email": email,
        "display_name": prof.get("display_name") or email,
        "tier": prof.get("tier") or "guest",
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
    trades = await store.trades(loginid) if loginid else []
    return web.json_response({
        "member": member, "trades": trades, "tier": tier,
        "loginid": loginid, "deriv_reachable": ok, "error": err,
        "can_trade": entitled(tier), "fetched_at": iso(now()),
    })


async def trade_control_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    if not entitled(tier):
        return web.json_response({"error": "not_entitled", "tier": tier}, status=403)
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
    asyncio.create_task(push_engine(session, target, active=active))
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
    if not entitled(tier):
        return web.json_response({"error": "not_entitled"}, status=403)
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
    if not entitled(tier):
        return web.json_response({"error": "not_entitled"}, status=403)
    try:
        body = await request.json()
        rp = min(10.0, max(0.1, float(body.get("risk_pct", 1))))
        rm = min(5, max(1, int(body.get("max_positions", 1))))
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

    try:
        async with session.post(f"{BOT_URL}/internal/close",
                                json={"trade_id": trade["id"], "loginid": trade["member_id"]},
                                headers={"X-SP-CONTROL": CONTROL_SECRET},
                                timeout=aiohttp.ClientTimeout(total=18)) as r:
            res = await r.json()
            if r.status != 200:
                return web.json_response(res, status=r.status)
            return web.json_response({"ok": True, "trade_id": trade_id, "pnl": res.get("pnl")})
    except Exception as e:
        log("WARN", "manual close proxy failed", err=str(e))
        return web.json_response({"error": "engine_unreachable"}, status=502)


async def trade_history_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, _, _ = await identity_for(store, row)
    if not loginid:
        return web.json_response([])
    return web.json_response(await store.trades(loginid, 500))


async def create_order_handler(request):
    session = request.app["http"]
    store = Store(session)
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)

    plan = (body.get("plan") or "").strip().lower()
    method = (body.get("method") or "").strip().lower()
    contact = (body.get("contact") or "").strip()
    txid = (body.get("txid") or "").strip()
    if plan not in PLAN_PRICES or method not in ("crypto", "card") or not contact:
        return web.json_response({"error": "invalid_order_fields"}, status=400)
    if method == "crypto" and not txid:
        return web.json_response({"error": "missing_txid"}, status=400)
    if len(txid) > 128 or any(ch.isspace() for ch in txid):
        return web.json_response({"error": "invalid_txid"}, status=400)
    if re.fullmatch(r"[0-9a-fA-F]{64}", txid):
        txid = txid.lower()

    uid = None
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    if jwt:
        user, _ = await supabase_user(session, jwt)
        if user:
            uid = user.get("id")

    if not uid:
        return web.json_response({"error": "signin_required", "detail": "Sign in before checkout."}, status=401)

    if txid:
        dup = await store.one(
            f"sp_orders?txid=eq.{urlq(txid, safe='')}&status=in.(pending,approved)&select=id&limit=1"
        )
        if dup:
            return web.json_response({"error": "duplicate_txid"}, status=409)

    price = PLAN_PRICES[plan]
    code = f"SP-{secrets.token_hex(3).upper()}"
    row = {
        "user_id": uid,
        "code": code,
        "plan": plan,
        "price": price,
        "amount_usdt": price if method == "crypto" else None,
        "method": method,
        "network": "TRC20" if method == "crypto" else None,
        "txid": txid or None,
        "contact": contact[:120],
        "status": "pending",
    }
    await store.insert("sp_orders", row)
    log("ORDER", "created", code=code, plan=plan, method=method, uid=uid)
    return web.json_response({"ok": True, "code": code, "plan": plan, "price": price, "status": "pending"})


async def list_orders_handler(request):
    session = request.app["http"]
    store = Store(session)
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "unauthorized"}, status=status)
    orders = await store.user_orders(user["id"])
    return web.json_response(orders)


async def mark_paid_order_handler(request):
    session = request.app["http"]
    store = Store(session)
    jwt = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "signin_required" if status == 401 else "auth_unreachable"}, status=status)
    uid = str(user.get("id") or "").strip()
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "bad_request"}, status=400)
    code = (body.get("code") or "").strip()
    if not code or len(code) > 32:
        return web.json_response({"error": "invalid_code"}, status=400)
    order = await store.one(
        f"sp_orders?code=eq.{urlq(code, safe='')}&user_id=eq.{urlq(uid, safe='')}&status=eq.pending&method=eq.card&select=id&limit=1"
    )
    if not order:
        return web.json_response({"error": "order_not_found"}, status=404)
    await store.update("sp_orders",
                       f"id=eq.{urlq(str(order['id']), safe='')}&user_id=eq.{urlq(uid, safe='')}&status=eq.pending&method=eq.card",
                       {"status": "paid", "paid_at": iso(now())})
    return web.json_response({"ok": True, "code": code})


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
    app.router.add_route("OPTIONS", "/{tail:.*}", health_handler)
    return app


if __name__ == "__main__":
    log("BOOT", "sp-auth v4.2", port=PORT, client_id=DERIV_CLIENT_ID)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, print=None)
