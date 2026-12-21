#!/usr/bin/env python3
"""
SyntheticPulse - Auth & Identity Bridge v2.0
OAuth exchange, encrypted token vault, website-identity provisioning,
per-member trade controls, history, and legacy-approval bridging.
All Deriv calls use the NEW Options API (legacy v3 retired).
"""
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

import aiohttp
from aiohttp import web
from cryptography.fernet import Fernet

# ── CONFIG ────────────────────────────────────────────────────────────
SUPABASE_URL   = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY   = os.environ.get("SUPABASE_SERVICE_KEY", "")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "sb_publishable_VKt7eR9nC5jOT5GH4oDqjg_0ZYyKxm1")
VAULT_KEY      = os.environ.get("VAULT_KEY", "")
DERIV_CLIENT_ID = os.environ.get("DERIV_CLIENT_ID", "35g3igfmFoFYpwLXcjbGN")
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "https://syntheticpulse-web.vercel.app")
BOT_URL        = os.environ.get("BOT_URL", "https://sp-engine.onrender.com").rstrip("/")
CONTROL_SECRET = os.environ.get("CONTROL_SECRET", "")
PORT           = int(os.environ.get("PORT", "10000"))

DERIV_TOKEN_URL = "https://auth.deriv.com/oauth2/token"
DERIV_REST      = "https://api.derivws.com/trading/v1/options"
DEFAULT_REDIRECT = "https://syntheticpulse-web.vercel.app/callback.html"

fernet = Fernet(VAULT_KEY.encode()) if VAULT_KEY else None

# ── HELPERS ───────────────────────────────────────────────────────────
def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()

def now():
    return datetime.now(timezone.utc)

def iso(dt) -> str:
    return dt.isoformat()

def parse_iso(s: str):
    dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt

def sb_headers(extra=None):
    h = {"apikey": SUPABASE_KEY,
         "Authorization": f"Bearer {SUPABASE_KEY}",
         "Content-Type": "application/json"}
    if extra:
        h.update(extra)
    return h

async def sb_request(session, method, path, data=None, headers_extra=None):
    """PostgREST call. GET always returns parsed rows (representation)."""
    url = f"{SUPABASE_URL}/rest/v1/{path}"
    prefer = "return=representation" if method == "GET" else "return=minimal"
    headers = sb_headers({"Prefer": prefer, **(headers_extra or {})})
    async with session.request(method, url, json=data, headers=headers) as r:
        if r.status >= 300:
            raise Exception(f"Supabase {r.status}: {await r.text()}")
        if method == "GET" or "return=representation" in headers.get("Prefer", ""):
            return await r.json()
        return None

async def sb_upsert(session, table, row, on_conflict):
    """PostgREST upsert. Service role bypasses RLS."""
    url = f"{SUPABASE_URL}/rest/v1/{table}?on_conflict={on_conflict}"
    headers = sb_headers({"Prefer": "resolution=merge-duplicates,return=minimal"})
    async with session.post(url, json=row, headers=headers) as r:
        if r.status >= 300:
            print(f"[upsert {table}] {r.status}: {await r.text()}", flush=True)
        return r.status < 300

# ── DERIV (NEW API) ───────────────────────────────────────────────────
async def get_deriv_accounts(session, token):
    async with session.get(f"{DERIV_REST}/accounts",
                           headers={"Authorization": f"Bearer {token}"}) as r:
        if r.status != 200:
            return []
        data = await r.json()
        return [{"account_id": a.get("account_id", ""),
                 "balance": a.get("balance", 0),
                 "currency": a.get("currency", "USD"),
                 "account_type": a.get("account_type", "demo"),
                 "group": a.get("group", ""),
                 "status": a.get("status", "active")}
                for a in (data.get("data") or [])]

async def exchange_code(session, code, verifier, redirect_uri):
    async with session.post(DERIV_TOKEN_URL, data={
            "grant_type": "authorization_code",
            "client_id": DERIV_CLIENT_ID,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri}) as r:
        data = await r.json()
        if r.status != 200:
            raise Exception(data.get("error_description") or data.get("error") or "exchange failed")
        return data["access_token"], int(data.get("expires_in", 2592000))

# ── SESSION / IDENTITY RESOLUTION ─────────────────────────────────────
async def load_session(session, request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    rows = await sb_request(session, "GET",
                            f"sp_sessions?token_hash=eq.{sha(auth[7:].strip())}&select=*")
    if not rows:
        return None
    row = rows[0]
    if parse_iso(row["expires_at"]) <= now():
        await sb_request(session, "DELETE",
                         f"sp_sessions?token_hash=eq.{row['token_hash']}")
        return None
    return row

async def identity_for(session, row):
    """Return (loginid, sp_user_id, tier) for a session row."""
    accounts = row.get("accounts") or []
    loginid = accounts[0].get("account_id", "") if accounts else ""
    sp_uid = row.get("sp_user_id")
    if not sp_uid and loginid:
        links = await sb_request(session, "GET",
                                 f"sp_deriv_links?deriv_loginid=eq.{loginid}&select=user_id&limit=1")
        if links:
            sp_uid = links[0]["user_id"]
    tier = "guest"
    if sp_uid:
        prof = await sb_request(session, "GET",
                                f"sp_profiles?id=eq.{sp_uid}&select=tier&limit=1")
        if prof:
            tier = prof[0].get("tier", "guest")
    return loginid, sp_uid, tier

async def provision_accounts(session, sp_uid, token_enc, accounts):
    if not sp_uid or not accounts:
        return
    member_tier = "guest"
    prof = await sb_request(session, "GET",
        f"sp_profiles?id=eq.{sp_uid}&select=tier&limit=1")
    if prof:
        member_tier = prof[0].get("tier") or "guest"

    existing = await sb_request(session, "GET",
        f"sp_deriv_links?user_id=eq.{sp_uid}&select=deriv_loginid,is_primary")
    cur_prim = next((x["deriv_loginid"] for x in existing if x.get("is_primary")), None)
    ordered = sorted(accounts, key=lambda a: 0 if a.get("account_type") == "real" else 1)
    prim_id = cur_prim or (ordered[0].get("account_id") if ordered else "")

    for acc in accounts:
        loginid = acc.get("account_id", "")
        if not loginid:
            continue
        current_active = False
        if member_tier != "guest":
            existing_member = await sb_request(session, "GET",
                f"sp_members?user_id=eq.{loginid}&select=is_active")
            if existing_member:
                current_active = bool(existing_member[0].get("is_active"))
        await sb_upsert(session, "sp_members", {
            "user_id": loginid,
            "deriv_token": token_enc,
            "account_type": acc.get("account_type", "demo"),
            "currency": acc.get("currency", "USD"),
            "sp_user_id": sp_uid,
            "is_active": current_active
        }, "user_id")
        await sb_upsert(session, "sp_deriv_links", {
            "user_id": sp_uid,
            "deriv_loginid": loginid,
            "is_primary": loginid == prim_id
        }, "user_id,deriv_loginid")

async def auth_user_from_supabase(session, request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if token.count(".") < 2:
        return None
    headers = {"Authorization": f"Bearer {token}",
               "apikey": SUPABASE_ANON_KEY or SUPABASE_KEY}
    async with session.get(f"{SUPABASE_URL}/auth/v1/user", headers=headers) as r:
        if r.status != 200:
            body = await r.text()
            print(f"[auth_user] supabase /auth/v1/user failed {r.status}: {body[:200]}", flush=True)
            return None
        try:
            return await r.json()
        except Exception:
            return None

# ── CORS ──────────────────────────────────────────────────────────────
@web.middleware
async def cors_middleware(request, handler):
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        try:
            resp = await handler(request)
        except web.HTTPException as e:
            resp = e
        except Exception as e:
            print(f"[error] {e}", flush=True)
            resp = web.json_response({"error": "internal", "detail": str(e)}, status=500)
    origin = request.headers.get("Origin", "")
    if origin == ALLOWED_ORIGIN:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-SP-User-Id"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
        resp.headers["Vary"] = "Origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp

# ── HANDLERS ──────────────────────────────────────────────────────────
async def health_handler(request):
    return web.json_response({"status": "ok", "service": "sp-auth",
                              "version": "2.0", "client_id": DERIV_CLIENT_ID})

async def exchange_handler(request):
    if not fernet:
        return web.json_response({"error": "server_misconfigured",
                                  "detail": "VAULT_KEY missing"}, status=503)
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
        try:
            access_token, expires_in = await exchange_code(session, code, verifier, redirect_uri)
            accounts = await get_deriv_accounts(session, access_token)
            session_token = secrets.token_urlsafe(32)
            expires_at = now() + timedelta(seconds=max(300, expires_in - 120))
            row = {"token_hash": sha(session_token),
                   "token_enc": fernet.encrypt(access_token.encode()).decode(),
                   "expires_at": iso(expires_at),
                   "accounts": accounts,
                   "accounts_fetched_at": iso(now())}
            sp_uid = (request.headers.get("X-SP-User-Id") or "").strip() or (row.get("sp_user_id") or "").strip()
            if sp_uid:
                row["sp_user_id"] = sp_uid
            await sb_request(session, "POST", "sp_sessions", data=[row])
            if sp_uid and accounts:
                await provision_accounts(session, sp_uid, row["token_enc"], accounts)
            return web.json_response({
                "session": session_token,
                "expires_at": iso(expires_at),
                "accounts": accounts,
                "user_id": accounts[0]["account_id"] if accounts else ""})
        except Exception as e:
            return web.json_response({"error": "exchange_failed", "detail": str(e)}, status=400)

async def me_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        return web.json_response({"user_id": loginid, "sp_user_id": sp_uid,
                                  "tier": tier, "accounts": row.get("accounts") or [],
                                  "expires_at": row["expires_at"]})

async def accounts_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        fresh = request.query.get("fresh") == "1"
        fetched = row.get("accounts_fetched_at")
        age = (now() - parse_iso(fetched)).total_seconds() if fetched else 9999
        if not fresh and age < 15:
            return web.json_response({"accounts": row.get("accounts") or [],
                                      "fetched_at": fetched, "cached": True})
        access_token = fernet.decrypt(row["token_enc"].encode()).decode()
        accounts = await get_deriv_accounts(session, access_token)
        await sb_request(session, "PATCH",
                         f"sp_sessions?token_hash=eq.{row['token_hash']}",
                         data={"accounts": accounts, "accounts_fetched_at": iso(now())})
        # ── provision website identity → engine plumbing ──
        sp_uid = (request.headers.get("X-SP-User-Id") or "").strip() or (row.get("sp_user_id") or "").strip()
        if sp_uid and accounts:
            member_tier = "guest"
            prof = await sb_request(session, "GET",
                f"sp_profiles?id=eq.{sp_uid}&select=tier&limit=1")
            if prof:
                member_tier = prof[0].get("tier") or "guest"
            existing = await sb_request(session, "GET",
                f"sp_deriv_links?user_id=eq.{sp_uid}&select=deriv_loginid,is_primary")
            cur_prim = next((x["deriv_loginid"] for x in existing if x.get("is_primary")), None)
            ordered = sorted(accounts, key=lambda a: 0 if a.get("account_type") == "real" else 1)
            prim_id = cur_prim or (ordered[0].get("account_id") if ordered else "")
            for acc in accounts:
                loginid = acc.get("account_id", "")
                if not loginid:
                    continue
                current_active = False
                if member_tier != "guest":
                    existing_member = await sb_request(session, "GET",
                        f"sp_members?user_id=eq.{loginid}&select=is_active")
                    if existing_member:
                        current_active = bool(existing_member[0].get("is_active"))
                await sb_upsert(session, "sp_members", {
                    "user_id": loginid,
                    "deriv_token": row["token_enc"],
                    "account_type": acc.get("account_type", "demo"),
                    "currency": acc.get("currency", "USD"),
                    "sp_user_id": sp_uid,
                    "is_active": current_active
                }, "user_id")
                await sb_upsert(session, "sp_deriv_links", {
                    "user_id": sp_uid,
                    "deriv_loginid": loginid,
                    "is_primary": loginid == prim_id
                }, "user_id,deriv_loginid")
            await sb_request(session, "PATCH",
                f"sp_sessions?token_hash=eq.{row['token_hash']}",
                data={"sp_user_id": sp_uid})
        return web.json_response({"accounts": accounts,
                                  "fetched_at": iso(now()), "cached": False})

async def logout_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        accounts = row.get("accounts") or []
        loginid = accounts[0].get("account_id", "") if accounts else ""
        # safety: pause trading on disconnect so a revoked token is never used
        if loginid:
            await sb_request(session, "PATCH", f"sp_members?user_id=eq.{loginid}",
                             data={"is_active": False})
        await sb_request(session, "DELETE",
                         f"sp_sessions?token_hash=eq.{row['token_hash']}")
        return web.json_response({"ok": True})

async def trade_unlock_handler(request):
    """Legacy order-code approval bridge (sp_approvals_legacy)."""
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "bad_request"}, status=400)
        code = (body.get("code") or "").strip().upper()
        if not code:
            return web.json_response({"error": "missing_code"}, status=400)
        hits = await sb_request(session, "GET",
                                f"sp_approvals_legacy?order_code=eq.{code}&paid=eq.true&select=*")
        if not hits:
            return web.json_response({"error": "not_approved",
                                      "detail": "Order not approved yet."}, status=403)
        legacy = hits[0]
        tier = "institution" if legacy.get("tier") == "institution" else "operator"
        loginid, sp_uid, _ = await identity_for(session, row)
        await sb_request(session, "PATCH",
                         f"sp_sessions?token_hash=eq.{row['token_hash']}",
                         data={"order_code": code})
        if sp_uid:
            await sb_request(session, "PATCH", f"sp_profiles?id=eq.{sp_uid}",
                             data={"tier": tier})
            await sb_upsert(session, "sp_orders", {
                "user_id": sp_uid, "code": code,
                "plan": legacy.get("tier", "operator"),
                "price": float(legacy.get("price") or 0),
                "contact": legacy.get("contact"),
                "status": "approved", "approved_at": iso(now())
            }, "code")
        return web.json_response({"ok": True, "tier": tier})

async def trade_status_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        if tier == "guest":
            return web.json_response({"error": "not_entitled"}, status=403)
        members = await sb_request(session, "GET",
                                   f"sp_members?user_id=eq.{loginid}&select=*")
        member = members[0] if members else {"user_id": loginid, "balance": 0,
                                            "daily_pnl": 0, "max_positions": 1,
                                            "is_active": False}
        trades = await sb_request(session, "GET",
                                  f"member_trades?member_id=eq.{loginid}&status=eq.open&select=id")
        engine_running = False
        try:
            async with session.get(f"{BOT_URL}/health") as r:
                if r.status == 200:
                    engine_running = (await r.json()).get("running", False)
        except Exception:
            pass
        return web.json_response({"member": member,
                                  "open_positions": len(trades),
                                  "running": bool(member.get("is_active")),
                                  "engine_running": engine_running,
                                  "tier": tier,
                                  "order_code": row.get("order_code")})

async def trade_control_handler(request):
    """PER-MEMBER pause/resume (not a global kill switch)."""
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        if tier == "guest":
            return web.json_response({"error": "not_entitled"}, status=403)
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
        await sb_request(session, "PATCH", f"sp_members?user_id=eq.{loginid}",
                         data={"is_active": active})
        return web.json_response({"running": active, "scope": "member"})

async def trade_history_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        if tier == "guest":
            return web.json_response({"error": "not_entitled"}, status=403)
        days = {"1d": 1, "7d": 7, "30d": 30, "90d": 90}.get(request.query.get("range", "all"))
        query = f"member_trades?member_id=eq.{loginid}&order=opened_at.desc&limit=2000&select=*"
        if days:
            since = (now() - timedelta(days=days)).isoformat()
            query += f"&opened_at=gte.{since}"
        rows = await sb_request(session, "GET", query)
        return web.json_response(rows or [])

async def profile_handler(request):
    async with aiohttp.ClientSession() as session:
        user = await auth_user_from_supabase(session, request)
        if not user:
            return web.json_response({"error": "no_session"}, status=401)
        uid = user.get("id")
        email = user.get("email") or ""
        prof = await sb_request(session, "GET",
            f"sp_profiles?id=eq.{uid}&select=id,display_name,tier&limit=1")
        p = prof[0] if prof else {}
        tier = p.get("tier") or "guest"
        display_name = p.get("display_name") or email
        links = await sb_request(session, "GET",
            f"sp_deriv_links?user_id=eq.{uid}&select=deriv_loginid,is_primary")
        if not links:
            sess_rows = await sb_request(session, "GET",
                f"sp_sessions?sp_user_id=eq.{uid}&order=expires_at.desc&limit=1")
            if sess_rows:
                sr = sess_rows[0]
                accs = sr.get("accounts") or []
                if accs and sr.get("token_enc"):
                    await provision_accounts(session, uid, sr["token_enc"], accs)
                    links = await sb_request(session, "GET",
                        f"sp_deriv_links?user_id=eq.{uid}&select=deriv_loginid,is_primary")
        return web.json_response({
            "id": uid, "email": email,
            "display_name": display_name,
            "tier": tier,
            "links": links or []
        })

async def private_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        if not loginid:
            return web.json_response({"member": None, "trades": [], "tier": tier, "loginid": ""})
        members = await sb_request(session, "GET",
            f"sp_members?user_id=eq.{loginid}&select=*&limit=1")
        member = members[0] if members else None
        if not member and sp_uid and row.get("token_enc"):
            await provision_accounts(session, sp_uid, row["token_enc"], row.get("accounts") or [])
            members = await sb_request(session, "GET",
                f"sp_members?user_id=eq.{loginid}&select=*&limit=1")
            member = members[0] if members else None
        try:
            access_token = fernet.decrypt(row["token_enc"].encode()).decode()
            accs = await get_deriv_accounts(session, access_token)
            acc = next((a for a in accs if a.get("account_id") == loginid), None)
            if acc:
                if not member:
                    member = {"user_id": loginid}
                member["balance"] = float(acc.get("balance") or 0)
                member["currency"] = acc.get("currency", "USD")
                member["account_type"] = acc.get("account_type", "demo")
                await sb_request(session, "PATCH", f"sp_members?user_id=eq.{loginid}",
                                 data={"balance": member["balance"], "currency": member["currency"]})
        except Exception as e:
            print(f"[private] balance fetch failed: {e}", flush=True)
        trades = await sb_request(session, "GET",
            f"member_trades?member_id=eq.{loginid}&order=opened_at.desc&limit=2000&select=*")
        return web.json_response({
            "member": member,
            "trades": trades or [],
            "tier": tier,
            "loginid": loginid
        })

async def trade_risk_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        if tier == "guest":
            return web.json_response({"error": "not_entitled"}, status=403)
        if not loginid:
            return web.json_response({"error": "no_account"}, status=400)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "bad_request"}, status=400)
        rp = min(10.0, max(0.1, float(body.get("risk_pct", 1))))
        rm = min(5, max(1, int(body.get("max_positions", 1))))
        rd = min(25.0, max(1.0, float(body.get("daily_loss_limit", 5))))
        await sb_request(session, "PATCH", f"sp_members?user_id=eq.{loginid}",
                         data={"risk_pct": rp, "max_positions": rm, "daily_loss_limit": rd})
        return web.json_response({"ok": True, "risk_pct": rp,
                                  "max_positions": rm, "daily_loss_limit": rd})

async def switch_account_handler(request):
    async with aiohttp.ClientSession() as session:
        row = await load_session(session, request)
        if not row:
            return web.json_response({"error": "no_session"}, status=401)
        loginid, sp_uid, tier = await identity_for(session, row)
        if tier == "guest":
            return web.json_response({"error": "not_entitled"}, status=403)
        if not sp_uid:
            return web.json_response({"error": "not_linked"}, status=400)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "bad_request"}, status=400)
        target = (body.get("loginid") or "").strip()
        if not target:
            return web.json_response({"error": "missing_loginid"}, status=400)
        owned = await sb_request(session, "GET",
            f"sp_deriv_links?user_id=eq.{sp_uid}&deriv_loginid=eq.{target}&select=deriv_loginid&limit=1")
        if not owned:
            return web.json_response({"error": "not_linked"}, status=403)
        await sb_request(session, "PATCH",
            f"sp_deriv_links?user_id=eq.{sp_uid}&is_primary=eq.true",
            data={"is_primary": False})
        await sb_request(session, "PATCH",
            f"sp_deriv_links?user_id=eq.{sp_uid}&deriv_loginid=eq.{target}",
            data={"is_primary": True})
        if loginid and loginid != target:
            await sb_request(session, "PATCH", f"sp_members?user_id=eq.{loginid}",
                             data={"is_active": False})
        await sb_request(session, "PATCH", f"sp_members?user_id=eq.{target}",
                         data={"is_active": False})
        return web.json_response({"ok": True, "primary": target, "running": False})

async def demo_handler(request):
    return web.json_response({
        "error": "legacy_endpoint_retired",
        "detail": "Create demo accounts inside Deriv (app.deriv.com). "
                  "The engine trades the Options-platform demo wallet once linked."}, status=410)

# ── APP ───────────────────────────────────────────────────────────────
def make_app():
    app = web.Application(middlewares=[cors_middleware])
    app.router.add_get("/", health_handler)
    app.router.add_get("/health", health_handler)
    app.router.add_post("/auth/exchange", exchange_handler)
    app.router.add_post("/auth/logout", logout_handler)
    app.router.add_get("/api/me", me_handler)
    app.router.add_get("/api/accounts", accounts_handler)
    app.router.add_get("/api/profile", profile_handler)
    app.router.add_get("/api/private", private_handler)
    app.router.add_post("/api/trade/risk", trade_risk_handler)
    app.router.add_post("/api/trade/switch", switch_account_handler)
    app.router.add_post("/api/demo", demo_handler)
    app.router.add_post("/api/trade/unlock", trade_unlock_handler)
    app.router.add_get("/api/trade/status", trade_status_handler)
    app.router.add_post("/api/trade/control", trade_control_handler)
    app.router.add_get("/api/trade/history", trade_history_handler)
    app.router.add_route("OPTIONS", "/{tail:.*}", health_handler)
    return app

if __name__ == "__main__":
    print(f"[boot] sp-auth v2.0 on :{PORT} | client_id={DERIV_CLIENT_ID}", flush=True)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, print=None)
