#!/usr/bin/env python3
"""
SyntheticPulse - Auth & Identity Bridge v3.0
Verified Deriv linking, live balances, fast per-member controls, guest gating.
All DB access is isolated in Store — swap that class to change database.
"""
import asyncio
import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone

import aiohttp
from aiohttp import web
from cryptography.fernet import Fernet

# ── CONFIG ────────────────────────────────────────────────────────────
SUPABASE_URL      = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY      = os.environ.get("SUPABASE_SERVICE_KEY", "")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "")
VAULT_KEY         = os.environ.get("VAULT_KEY", "")
DERIV_CLIENT_ID   = os.environ.get("DERIV_CLIENT_ID", "35g3igfmFoFYpwLXcjbGN")
ALLOWED_ORIGIN    = os.environ.get("ALLOWED_ORIGIN", "https://syntheticpulse-web.vercel.app")
BOT_URL           = os.environ.get("BOT_URL", "https://sp-engine.onrender.com").rstrip("/")
CONTROL_SECRET    = os.environ.get("CONTROL_SECRET", "")
AFFILIATE_TOKEN   = os.environ.get("DERIV_AFFILIATE", "HVVJVPTMA2MA")
PORT              = int(os.environ.get("PORT", "10000"))

DERIV_TOKEN_URL = "https://auth.deriv.com/oauth2/token"
DERIV_REST      = "https://api.derivws.com/trading/v1/options"
DEFAULT_REDIRECT = "https://syntheticpulse-web.vercel.app/callback.html"

SESS_TTL = 60      # session cache seconds
TIER_TTL = 20      # tier cache seconds
BAL_TTL  = 5       # live-balance cache seconds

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


# ── STORE: the only place that knows the database ─────────────────────
class Store:
    """Supabase/PostgREST implementation. Replace this class to swap databases."""

    def __init__(self, session):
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

    async def rpc(self, fn, args):
        await self._req("POST", f"rpc/{fn}", args)
        return True

    # ── domain helpers (DB-agnostic callers) ──
    async def profile(self, uid):
        return await self.one(f"sp_profiles?id=eq.{uid}&select=id,tier,display_name&limit=1")

    async def auth_email(self, uid):
        try:
            async with self.s.get(f"{SUPABASE_URL}/auth/v1/users/{uid}",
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

    async def set_tier(self, uid, tier):
        return await self.update("sp_profiles", f"id=eq.{uid}", {"tier": tier})

    async def links(self, uid):
        return await self.rows(f"sp_deriv_links?user_id=eq.{uid}&select=deriv_loginid,is_primary")

    async def member(self, loginid):
        return await self.one(f"sp_members?user_id=eq.{loginid}&select=*&limit=1")

    async def upsert_member(self, row):
        return await self.upsert("sp_members", row, "user_id")

    async def upsert_link(self, uid, loginid, primary):
        return await self.upsert("sp_deriv_links",
                                 {"user_id": uid, "deriv_loginid": loginid, "is_primary": primary},
                                 "user_id,deriv_loginid")

    async def set_active(self, loginid, active):
        return await self.update("sp_members", f"user_id=eq.{loginid}", {"is_active": bool(active)})

    async def set_balance(self, loginid, bal):
        return await self.update("sp_members", f"user_id=eq.{loginid}", {"balance": round(bal, 2)})

    async def set_primary(self, uid, loginid):
        await self.update("sp_deriv_links", f"user_id=eq.{uid}", {"is_primary": False})
        await self.update("sp_deriv_links", f"user_id=eq.{uid}&deriv_loginid=eq.{loginid}",
                          {"is_primary": True})

    async def trades(self, loginid, limit=60):
        return await self.rows(f"member_trades?member_id=eq.{loginid}"
                               f"&order=opened_at.desc&limit={limit}&select=*")


# ── CACHES (kill the round-trip waterfall) ────────────────────────────
_sess_cache = {}   # token_hash -> (row, ts)
_tier_cache = {}   # uid -> (tier, ts)
_bal_cache = {}    # token_hash -> (accounts, ts)


def cache_get(d, k, ttl):
    hit = d.get(k)
    if hit and (time.time() - hit[1]) < ttl:
        return hit[0]
    return None


def cache_put(d, k, v):
    d[k] = (v, time.time())


def cache_drop(token_hash=None, uid=None):
    if token_hash:
        _sess_cache.pop(token_hash, None)
        _bal_cache.pop(token_hash, None)
    if uid:
        _tier_cache.pop(uid, None)


# ── DERIV ─────────────────────────────────────────────────────────────
async def deriv_accounts_full(session, token):
    """(reachable, accounts, error). Never conflate 'unreachable' with 'no accounts'."""
    try:
        async with session.get(f"{DERIV_REST}/accounts",
                               headers={"Authorization": f"Bearer {token}"}, timeout=HTTP) as r:
            body = await r.text()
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
        out.append({"account_id": a.get("account_id", ""),
                    "balance": float(a.get("balance") or 0),
                    "currency": a.get("currency", "USD"),
                    "account_type": a.get("account_type", "demo"),
                    "status": a.get("status", "active")})
    return True, out, None


async def exchange_code(session, code, verifier, redirect_uri):
    async with session.post(DERIV_TOKEN_URL, data={
        "grant_type": "authorization_code", "client_id": DERIV_CLIENT_ID,
        "code": code, "code_verifier": verifier, "redirect_uri": redirect_uri,
    }, timeout=HTTP) as r:
        data = await r.json()
        if r.status != 200:
            raise RuntimeError(data.get("error_description") or data.get("error") or "exchange_failed")
        return data["access_token"], int(data.get("expires_in", 3600))


# ── SESSION / IDENTITY ────────────────────────────────────────────────
async def load_session(store, request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    th = sha(auth[7:].strip())
    presenter = (request.headers.get("X-SP-User-Id") or "").strip()
    row = cache_get(_sess_cache, th, SESS_TTL)
    if row is None:
        row = await store.one(f"sp_sessions?token_hash=eq.{th}&select=*&limit=1")
        if not row:
            return None
        if parse_iso(row["expires_at"]) <= now():
            await store._req("DELETE", f"sp_sessions?token_hash=eq.{th}")
            return None
        cache_put(_sess_cache, th, row)
    owner = str(row.get("sp_user_id") or "").strip()
    if presenter and owner and presenter != owner:
        log("WARN", "session owner mismatch", presenter=presenter, owner=owner)
        return None
    return row

async def tier_cached(store, uid):
    if not uid:
        return "guest"
    hit = cache_get(_tier_cache, uid, TIER_TTL)
    if hit:
        return hit
    t = await store.tier_of(uid)
    cache_put(_tier_cache, uid, t)
    return t


async def identity_for(store, row):
    accounts = row.get("accounts") or []
    loginid = accounts[0]["account_id"] if accounts else ""
    uid = row.get("sp_user_id")
    if not uid and loginid:
        link = await store.one(f"sp_deriv_links?deriv_loginid=eq.{loginid}&select=user_id&limit=1")
        uid = (link or {}).get("user_id")
    return loginid, uid, await tier_cached(store, uid)


async def live_accounts(store, row, force=False):
    """Authoritative balances for the UI, cached briefly to respect rate limits."""
    th = row["token_hash"]
    if not force:
        hit = cache_get(_bal_cache, th, BAL_TTL)
        if hit:
            return True, hit, None
    token = fernet.decrypt(row["token_enc"].encode()).decode()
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
    cached_row = dict(row, accounts=accounts)
    cache_put(_sess_cache, th, cached_row)
    return True, accounts, None


async def provision(store, uid, token_enc, accounts):
    """Create/refresh member rows. Never auto-activates. Guests are always paused."""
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
        link = await store.one(
            f"sp_deriv_links?deriv_loginid=eq.{lid}&select=user_id")
        if link and link.get("user_id") and link["user_id"] != uid:
            log("WARN", "provision skip: owned elsewhere",
                loginid=lid, owner=link["user_id"])
            continue
        prev = await store.member(lid)
        active = bool((prev or {}).get("is_active")) and tier != "guest"
        await store.upsert_member({
            "user_id": lid, "deriv_token": token_enc,
            "account_type": a.get("account_type", "demo"),
            "balance": a.get("balance", 0), "currency": a.get("currency", "USD"),
            "sp_user_id": uid, "is_active": active,
        })
        await store.upsert_link(uid, lid, lid == prim)


async def push_engine(loginid, active):
    """Fire-and-forget: make the engine see the change now, not in 60s."""
    if not CONTROL_SECRET:
        return
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=8)) as s:
            await s.post(f"{BOT_URL}/internal/member",
                         json={"loginid": loginid, "active": bool(active)},
                         headers={"X-SP-CONTROL": CONTROL_SECRET})
    except Exception as e:
        log("WARN", "engine push failed", err=str(e))


def affiliate_payload():
    return {"affiliate_token": AFFILIATE_TOKEN, "oauth_signup": True,
            "signup_hint": "Create a Deriv account through SyntheticPulse to be tagged to our partner ID."}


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
            log("ERROR", "handler", path=request.path, err=str(e))
            resp = web.json_response({"error": "internal", "detail": str(e)}, status=500)
    origin = request.headers.get("Origin", "")
    if origin == ALLOWED_ORIGIN or origin.startswith("http://localhost"):
        resp.headers["Access-Control-Allow-Origin"] = origin
    else:
        resp.headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-SP-User-Id, X-SP-CONTROL"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Vary"] = "Origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def entitled(tier):
    return tier in ("test", "operator", "institution")


# ── HANDLERS ──────────────────────────────────────────────────────────
async def health_handler(request):
    return web.json_response({"status": "ok", "service": "sp-auth", "version": "3.0", "warm": True})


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
    if not code or not verifier:
        return web.json_response({"error": "missing_code_or_verifier"}, status=400)

    async with aiohttp.ClientSession() as session:
        store = Store(session)
        try:
            token, expires_in = await exchange_code(session, code, verifier, redirect_uri)
        except Exception as e:
            return web.json_response({"error": "exchange_failed", "detail": str(e)}, status=400)

        ok, accounts, err = await deriv_accounts_full(session, token)
        if not ok:
            log("WARN", "deriv unreachable during link", err=err)
            return web.json_response({"error": "deriv_unreachable", "detail": err,
                                      "linked": False}, status=502)
        if not accounts:
            log("INFO", "no deriv account for this login")
            return web.json_response(dict({"linked": False, "reason": "no_deriv_account"},
                                          **affiliate_payload()))

        uid = (request.headers.get("X-SP-User-Id") or "").strip()
        lids = [a["account_id"] for a in accounts if a.get("account_id")]
        if uid and lids:
            inlist = ",".join('"' + x + '"' for x in lids)
            existing = await store.rows(
                f"sp_deriv_links?deriv_loginid=in.({inlist})&select=user_id")
            owners = {x.get("user_id") for x in existing if x.get("user_id")}
            if owners and uid not in owners:
                my_email = await store.auth_email(uid)
                same_human = bool(my_email) and all(
                    (await store.auth_email(o)) == my_email for o in owners)
                if same_human:
                    for o in owners:
                        await store._req("PATCH", f"sp_deriv_links?user_id=eq.{o}", {"user_id": uid})
                        await store._req("PATCH", f"sp_members?sp_user_id=eq.{o}", {"sp_user_id": uid})
                        await store._req("PATCH", f"sp_sessions?sp_user_id=eq.{o}", {"sp_user_id": uid})
                    cache_drop(uid=uid)
                    for o in owners:
                        cache_drop(uid=o)
                    log("INFO", "identity merged on re-link", uid=uid, merged_from=sorted(owners))
                else:
                    log("WARN", "link refused: accounts owned elsewhere", uid=uid, owners=owners)
                    return web.json_response(
                        {"linked": False, "reason": "accounts_linked_elsewhere",
                         "detail": "These Deriv accounts belong to another SyntheticPulse user. Sign in as that user, or use a private window."},
                        status=409)
                for o in others:
                    await store._req("PATCH", f"sp_deriv_links?user_id=eq.{o}", {"user_id": uid})
                    await store._req("PATCH", f"sp_members?sp_user_id=eq.{o}", {"sp_user_id": uid})
                    await store._req("PATCH", f"sp_sessions?sp_user_id=eq.{o}", {"sp_user_id": uid})
                cache_drop(uid=uid)
                for o in others:
                    cache_drop(uid=o)
                log("INFO", "identity merged on re-link", uid=uid, merged_from=sorted(others))
        session_token = secrets.token_urlsafe(32)
        expires_at = now() + timedelta(seconds=max(300, expires_in))
        token_enc = fernet.encrypt(token.encode()).decode()
        row = {"token_hash": sha(session_token), "token_enc": token_enc,
               "expires_at": iso(expires_at), "accounts": accounts,
               "accounts_fetched_at": iso(now())}
        if uid:
            row["sp_user_id"] = uid
        await store.insert("sp_sessions", row)
        await provision(store, uid, token_enc, accounts)
        tier = await tier_cached(store, uid)
        log("INFO", "linked", accounts=len(accounts), tier=tier)
        return web.json_response({"linked": True, "session": session_token,
                                  "expires_at": iso(expires_at), "accounts": accounts,
                                  "user_id": accounts[0]["account_id"], "tier": tier})


async def me_handler(request):
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        row = await load_session(store, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, uid, tier = await identity_for(store, row)
        return web.json_response({"user_id": loginid, "sp_user_id": uid, "tier": tier,
                                  "accounts": row.get("accounts") or [],
                                  "expires_at": row["expires_at"]})


async def accounts_handler(request):
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        row = await load_session(store, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        force = request.query.get("fresh") == "1"
        ok, accounts, err = await live_accounts(store, row, force=force)
        uid = (request.headers.get("X-SP-User-Id") or row.get("sp_user_id") or "").strip()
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
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return web.json_response({"error": "no_session"}, status=401)
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        try:
            async with session.get(f"{SUPABASE_URL}/auth/v1/user", timeout=HTTP,
                                   headers={"Authorization": auth,
                                            "apikey": SUPABASE_ANON_KEY or SUPABASE_KEY}) as r:
                if r.status != 200:
                    return web.json_response({"error": "no_session"}, status=401)
                user = await r.json()
        except Exception as e:
            return web.json_response({"error": "auth_unreachable", "detail": str(e)}, status=502)
        uid = user.get("id")
        email = user.get("email") or ""
        prof = await store.profile(uid) or {}
        links = await store.links(uid)
        sess = await store.one(f"sp_sessions?sp_user_id=eq.{uid}&order=expires_at.desc&limit=1")
        reachable, linked = True, bool(links)
        if sess and parse_iso(sess["expires_at"]) > now():
            ok, accounts, _ = await live_accounts(store, sess)
            reachable = ok
            linked = bool(ok and accounts)
            if ok and accounts:
                await provision(store, uid, sess["token_enc"], accounts)
                links = await store.links(uid)
        return web.json_response({"id": uid, "email": email,
                                  "display_name": prof.get("display_name") or email,
                                  "tier": prof.get("tier") or "guest",
                                  "links": links, "linked": linked,
                                  "deriv_reachable": reachable,
                                  **({} if linked else affiliate_payload())})


async def private_handler(request):
    async with aiohttp.ClientSession() as session:
        store = Store(session)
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
                member = {"user_id": loginid, "balance": acc["balance"],
                          "currency": acc["currency"], "account_type": acc["account_type"],
                          "is_active": False, "risk_pct": 1.0, "max_positions": 1,
                          "daily_loss_limit": 5.0, "daily_pnl": 0.0}
        if member:
            member.pop("deriv_token", None)
        trades = await store.trades(loginid) if loginid else []
        return web.json_response({"member": member, "trades": trades, "tier": tier,
                                  "loginid": loginid, "deriv_reachable": ok, "error": err,
                                  "can_trade": entitled(tier), "fetched_at": iso(now())})


async def trade_control_handler(request):
    async with aiohttp.ClientSession() as session:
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
        asyncio.create_task(push_engine(target, active))
        member = await store.member(target)
        if member:
            member.pop("deriv_token", None)
        return web.json_response({"running": active, "scope": "member",
                                  "loginid": target, "member": member, "tier": tier})


async def trade_switch_handler(request):
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        row = await load_session(store, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, uid, tier = await identity_for(store, row)
        if not entitled(tier):
            return web.json_response({"error": "not_entitled"}, status=403)
        if not uid:
            return web.json_response({"error": "not_linked"}, status=409)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "bad_request"}, status=400)
        target = (body.get("loginid") or "").strip()
        owned = await store.one(f"sp_deriv_links?user_id=eq.{uid}&deriv_loginid=eq.{target}&select=id")
        if not owned:
            return web.json_response({"error": "not_linked"}, status=403)
        await store.set_primary(uid, target)
        for l in await store.links(uid):
            await store.set_active(l["deriv_loginid"], False)
            asyncio.create_task(push_engine(l["deriv_loginid"], False))
        return web.json_response({"ok": True, "primary": target, "running": False})


async def trade_risk_handler(request):
    async with aiohttp.ClientSession() as session:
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
        rp = min(10.0, max(0.1, float(body.get("risk_pct", 1))))
        rm = min(5, max(1, int(body.get("max_positions", 1))))
        rd = min(25.0, max(1.0, float(body.get("daily_loss_limit", 5))))
        links = await store.links(uid) if uid else []
        target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
        if not target:
            return web.json_response({"error": "no_account"}, status=409)
        await store.update("sp_members", f"user_id=eq.{target}",
                           {"risk_pct": rp, "max_positions": rm, "daily_loss_limit": rd})
        return web.json_response({"ok": True, "risk_pct": rp, "max_positions": rm,
                                  "daily_loss_limit": rd})


async def trade_history_handler(request):
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        row = await load_session(store, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, uid, tier = await identity_for(store, row)
        if not loginid:
            return web.json_response([])
        return web.json_response(await store.trades(loginid, 200))


async def logout_handler(request):
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        row = await load_session(store, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        accounts = row.get("accounts") or []
        if accounts:
            lid = accounts[0]["account_id"]
            await store.set_active(lid, False)
            asyncio.create_task(push_engine(lid, False))
        await store._req("DELETE", f"sp_sessions?token_hash=eq.{row['token_hash']}")
        cache_drop(token_hash=row["token_hash"])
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
    async with aiohttp.ClientSession() as session:
        store = Store(session)
        row = await load_session(store, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, uid, tier = await identity_for(store, row)
        if uid:
            for l in await store.links(uid):
                lid = l["deriv_loginid"]
                await store.set_active(lid, False)
                asyncio.create_task(push_engine(lid, False))
                await store._req("DELETE",
                    f"sp_deriv_links?user_id=eq.{uid}&deriv_loginid=eq.{lid}")
        await store._req("DELETE", f"sp_sessions?token_hash=eq.{row['token_hash']}")
        cache_drop(token_hash=row["token_hash"], uid=uid)
        log("INFO", "link revoked", uid=uid, loginid=loginid)
        return web.json_response({"ok": True})


def make_app():
    app = web.Application(middlewares=[cors])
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
    app.router.add_get("/api/trade/history", trade_history_handler)
    app.router.add_post("/internal/refresh", internal_refresh_handler)
    app.router.add_post("/api/link/revoke", link_revoke_handler)
    app.router.add_route("OPTIONS", "/{tail:.*}", health_handler)
    return app


if __name__ == "__main__":
    log("BOOT", "sp-auth v3.0", port=PORT, client_id=DERIV_CLIENT_ID)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, print=None)
