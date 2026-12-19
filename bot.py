#!/usr/bin/env python3
"""
SyntheticPulse - SP-AUTH v1.0
OAuth 2.0 (PKCE) bridge: syntheticpulse-web.vercel.app <-> Deriv.
Exchanges codes server-side, encrypts Deriv tokens (AES-256-GCM) in Supabase,
issues opaque browser sessions, reads balances, creates demo accounts.
"""
import asyncio
import base64
import hashlib
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone

import aiohttp
from aiohttp import web
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def _env(k, d=""):
    return os.environ.get(k, d)

CLIENT_ID      = _env("DERIV_CLIENT_ID", "35142")
REDIRECT_URI   = _env("DERIV_REDIRECT_URI", "https://syntheticpulse-web.vercel.app/callback.html")
ALLOWED_ORIGIN = _env("ALLOWED_ORIGIN", "https://syntheticpulse-web.vercel.app")
SUPABASE_URL   = _env("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY   = _env("SUPABASE_SERVICE_KEY", "")
VAULT_KEY      = _env("VAULT_KEY", "")
DEMO_GROUP     = _env("DEMO_GROUP", "row")
TOKEN_URL      = "https://auth.deriv.com/oauth2/token"
API_BASE       = "https://api.derivws.com"
PORT           = int(_env("PORT", "10000"))
START          = time.time()

_aes = None
def aes():
    global _aes
    if _aes is None:
        _aes = AESGCM(base64.b64decode(VAULT_KEY))
    return _aes

def encrypt(plain):
    nonce = os.urandom(12)
    ct = aes().encrypt(nonce, plain.encode(), None)
    return base64.b64encode(nonce + ct).decode()

def decrypt(blob):
    raw = base64.b64decode(blob)
    return aes().decrypt(raw[:12], raw[12:], None).decode()

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def now():
    return datetime.now(timezone.utc)

def iso(dt):
    return dt.isoformat()

def parse_iso(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

def iso_z(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def config_ok():
    return bool(SUPABASE_URL and SUPABASE_KEY and VAULT_KEY)

def sb_headers():
    return {"apikey": SUPABASE_KEY, "Authorization": "Bearer " + SUPABASE_KEY,
            "Content-Type": "application/json"}

async def sb_insert(http, row):
    url = SUPABASE_URL + "/rest/v1/sp_sessions"
    h = dict(sb_headers()); h["Prefer"] = "return=minimal"
    async with http.post(url, json=[row], headers=h) as r:
        if r.status >= 300:
            raise web.HTTPInternalServerError(text="vault write failed: " + str(r.status))

async def sb_get(http, token_hash):
    url = SUPABASE_URL + "/rest/v1/sp_sessions?token_hash=eq." + token_hash + "&select=*"
    async with http.get(url, headers=sb_headers()) as r:
        if r.status >= 300:
            raise web.HTTPInternalServerError(text="vault read failed: " + str(r.status))
        return await r.json()

async def sb_patch(http, token_hash, patch):
    url = SUPABASE_URL + "/rest/v1/sp_sessions?token_hash=eq." + token_hash
    h = dict(sb_headers()); h["Prefer"] = "return=minimal"
    async with http.patch(url, json=patch, headers=h) as r:
        return r.status

async def sb_delete(http, token_hash):
    url = SUPABASE_URL + "/rest/v1/sp_sessions?token_hash=eq." + token_hash
    async with http.delete(url, headers=sb_headers()) as r:
        return r.status

async def sb_cleanup(http):
    url = SUPABASE_URL + "/rest/v1/sp_sessions?expires_at=lt." + iso_z(now())
    try:
        async with http.delete(url, headers=sb_headers()) as r:
            return r.status
    except Exception:
        return 0

def norm_accounts(payload):
    data = payload.get("data", payload) if isinstance(payload, dict) else payload
    if isinstance(data, dict):
        data = [data]
    out = []
    for a in data or []:
        if not isinstance(a, dict):
            continue
        out.append({
            "account_id": a.get("account_id") or a.get("loginid") or a.get("id") or "",
            "balance": a.get("balance"),
            "currency": a.get("currency", "USD"),
            "account_type": a.get("account_type") or ("demo" if str(a.get("loginid", "")).startswith("VR") else "real"),
            "group": a.get("group", ""),
            "status": a.get("status", "active"),
        })
    return out

async def get_deriv_accounts(session, token):
    url = "https://api.derivws.com/trading/v1/options/accounts"
    async with session.get(url, headers={"Authorization": f"Bearer {token}"}) as r:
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

async def get_row(request):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise web.HTTPUnauthorized(text=json.dumps({"error": "no_session"}), content_type="application/json")
    tok = auth[7:].strip()
    if len(tok) < 20:
        raise web.HTTPUnauthorized(text=json.dumps({"error": "no_session"}), content_type="application/json")
    rows = await sb_get(request.app["http"], sha(tok))
    if not rows:
        raise web.HTTPUnauthorized(text=json.dumps({"error": "no_session"}), content_type="application/json")
    row = rows[0]
    if parse_iso(row["expires_at"]) <= now():
        await sb_delete(request.app["http"], row["token_hash"])
        raise web.HTTPUnauthorized(text=json.dumps({"error": "expired"}), content_type="application/json")
    return row

def jresp(data, status=200):
    return web.json_response(data, status=status)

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
            print("internal error:", repr(e)[:200], flush=True)
            resp = jresp({"error": "internal"}, 500)
    origin = request.headers.get("Origin", "")
    if origin == ALLOWED_ORIGIN:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Vary"] = "Origin"
    resp.headers["Cache-Control"] = "no-store"
    return resp

async def h_health(request):
    return jresp({"status": "ok", "service": "sp-auth", "client_id": CLIENT_ID,
                  "config_ok": config_ok(), "uptime_sec": int(time.time() - START)})

async def h_exchange(request):
    if not config_ok():
        return jresp({"error": "server_misconfigured",
                      "detail": "Set SUPABASE_URL, SUPABASE_SERVICE_KEY, VAULT_KEY in Render env."}, 503)
    try:
        body = await request.json()
    except Exception:
        return jresp({"error": "bad_request"}, 400)
    code = (body.get("code") or "").strip()
    verifier = (body.get("code_verifier") or "").strip()
    if not code or not verifier:
        return jresp({"error": "missing_code_or_verifier"}, 400)
    http = request.app["http"]
    form = {"grant_type": "authorization_code", "client_id": CLIENT_ID,
            "code": code, "code_verifier": verifier, "redirect_uri": REDIRECT_URI}
    async with http.post(TOKEN_URL, data=form) as r:
        tok = await r.json(content_type=None)
        status = r.status
    if status != 200 or "access_token" not in tok:
        print("exchange failed:", status, str(tok)[:160])
        return jresp({"error": "exchange_failed", "deriv_status": status,
                      "detail": tok.get("error_description") or tok.get("error") or "unknown"}, 400)
    access = tok["access_token"]
    expires_in = int(tok.get("expires_in", 2592000))
    st, acc_body = await deriv_get_accounts(http, access)
    if st == 401:
        return jresp({"error": "token_rejected"}, 400)
    accounts = norm_accounts(acc_body) if st == 200 else []
    session = secrets.token_urlsafe(32)
    expires_at = now() + timedelta(seconds=max(300, expires_in - 120))
    row = {"token_hash": sha(session), "token_enc": encrypt(access),
           "expires_at": iso(expires_at), "accounts": accounts,
           "accounts_fetched_at": iso(now())}
    await sb_insert(http, row)
    asyncio.ensure_future(sb_cleanup(http))
    print("client connected; accounts:", len(accounts))
    return jresp({"session": session, "expires_at": iso(expires_at), "accounts": accounts})

async def h_me(request):
    row = await get_row(request)
    return jresp({"connected": True, "expires_at": row["expires_at"],
                  "accounts": row.get("accounts") or [],
                  "fetched_at": row.get("accounts_fetched_at")})

async def h_accounts(request):
    row = await get_row(request)
    http = request.app["http"]
    fresh = request.query.get("fresh") == "1"
    fetched = row.get("accounts_fetched_at")
    age = (now() - parse_iso(fetched)).total_seconds() if fetched else 9999
    if not fresh and age < 15:
        return jresp({"accounts": row.get("accounts") or [], "fetched_at": fetched, "cached": True})
    token = decrypt(row["token_enc"])
    st, body = await deriv_get_accounts(http, token)
    if st == 401:
        return jresp({"error": "reconnect", "accounts": row.get("accounts") or []})
    if st != 200:
        return jresp({"error": "deriv_error", "deriv_status": st,
                      "accounts": row.get("accounts") or []}, 502)
    accounts = norm_accounts(body)
    ts = iso(now())
    await sb_patch(http, row["token_hash"], {"accounts": accounts, "accounts_fetched_at": ts})
    return jresp({"accounts": accounts, "fetched_at": ts, "cached": False})

async def h_demo(request):
    row = await get_row(request)
    http = request.app["http"]
    token = decrypt(row["token_enc"])
    st, body = await deriv_get_accounts(http, token)
    if st == 401:
        return jresp({"error": "reconnect"}, 200)
    accounts = norm_accounts(body) if st == 200 else []
    for a in accounts:
        if a["account_type"] == "demo":
            return jresp({"created": False, "accounts": accounts})
    group = next((a["group"] for a in accounts if a.get("group")), DEMO_GROUP)
    payload = {"currency": "USD", "group": group, "account_type": "demo"}
    url = API_BASE + "/trading/v1/options/accounts"
    async with http.post(url, json=payload,
                         headers={"Authorization": "Bearer " + token}) as r:
        cbody = await r.json(content_type=None)
        cstatus = r.status
    if cstatus not in (200, 201):
        msg = ""
        try:
            msg = cbody["errors"][0]["message"]
        except Exception:
            msg = str(cbody)[:160]
        return jresp({"error": "create_failed", "detail": msg}, 502)
    st2, body2 = await deriv_get_accounts(http, token)
    accounts2 = norm_accounts(body2) if st2 == 200 else accounts
    ts = iso(now())
    await sb_patch(http, row["token_hash"], {"accounts": accounts2, "accounts_fetched_at": ts})
    return jresp({"created": True, "accounts": accounts2})

async def h_logout(request):
    row = await get_row(request)
    await sb_delete(request.app["http"], row["token_hash"])
    return jresp({"ok": True})

async def on_startup(app):
    app["http"] = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25))

async def on_cleanup(app):
    await app["http"].close()

async def sb_members_find(http, code):
    url = SUPABASE_URL + "/rest/v1/sp_members?order_code=eq." + code + "&paid=eq.true&select=*"
    async with http.get(url, headers=sb_headers()) as r:
        if r.status >= 300:
            return []
        return await r.json()

async def h_trade_unlock(request):
    row = await get_row(request)
    try:
        body = await request.json()
    except Exception:
        return jresp({"error": "bad_request"}, 400)
    code = (body.get("code") or "").strip().upper()
    if not code:
        return jresp({"error": "missing_code"}, 400)
    hits = await sb_members_find(request.app["http"], code)
    if not hits:
        return jresp({"error": "not_approved", "detail": "Order not approved yet. The founder approves orders after payment clears."}, 403)
    await sb_patch(request.app["http"], row["token_hash"], {"order_code": code})
    return jresp({"ok": True, "tier": hits[0].get("tier", "")})

async def _entitled(row):
    return bool(row.get("order_code"))

async def h_trade_status(request):
    row = await get_row(request)
    if not await _entitled(row):
        return jresp({"error": "not_entitled"}, 403)
    url = _env("BOT_URL", "https://vol75-trend-bot.onrender.com").rstrip("/") + "/state"
    async with request.app["http"].get(url) as r:
        if r.status != 200:
            return jresp({"error": "engine_unreachable", "status": r.status}, 502)
        data = await r.json()
    data["entitled"] = True
    data["order_code"] = row.get("order_code")
    return jresp(data)

async def h_trade_control(request):
    row = await get_row(request)
    if not await _entitled(row):
        return jresp({"error": "not_entitled"}, 403)
    try:
        body = await request.json()
    except Exception:
        return jresp({"error": "bad_request"}, 400)
    action = (body.get("action") or "").lower()
    if action not in ("stop", "start", "restart"):
        return jresp({"error": "unknown_action"}, 400)
    url = _env("BOT_URL", "https://vol75-trend-bot.onrender.com").rstrip("/") + "/control"
    async with request.app["http"].post(url, json={"action": action},
                                        headers={"X-SP-CONTROL": _env("CONTROL_SECRET", "")}) as r:
        if r.status != 200:
            return jresp({"error": "control_rejected", "status": r.status}, 502)
        return jresp(await r.json())

async def trade_history_handler(request):
    """Fetches the authenticated member's trade history from Supabase."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return web.json_response({"error": "no_session"}, status=401)
    
    token_hash = sha(auth[7:].strip())
    
    async with aiohttp.ClientSession() as session:
        # 1. Validate session & check entitlement
        rows = await sb_request(session, "GET", f"sp_sessions?token_hash=eq.{token_hash}&select=*")
        if not rows:
            return web.json_response({"error": "no_session"}, status=401)
        
        row = rows[0]
        if parse_iso(row["expires_at"]) <= now():
            return web.json_response({"error": "expired"}, status=401)
            
        if not row.get("order_code"):
            return web.json_response({"error": "not_entitled"}, status=403)
            
        user_id = row.get("accounts", [{}])[0].get("account_id", "")
        if not user_id:
            return web.json_response({"error": "no_account"}, status=403)

        # 2. Build Supabase query based on requested time range
        rng = request.query.get("range", "all")
        days_map = {"1d": 1, "7d": 7, "30d": 30, "90d": 90, "all": None}
        days = days_map.get(rng)
        
        query = f"member_trades?member_id=eq.{user_id}&order=opened_at.desc&limit=2000&select=*"
        if days is not None:
            from datetime import datetime, timezone, timedelta
            since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            query += f"&opened_at=gte.{since}"
            
        # 3. Fetch and return trades (Note: Prefer=representation forces JSON return)
        trades = await sb_request(session, "GET", query, headers_extra={"Prefer": "return=representation"})
        return web.json_response(trades or [])

def make_app():
    app = web.Application(middlewares=[cors])
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_get("/health", h_health)
    app.router.add_post("/auth/exchange", h_exchange)
    app.router.add_get("/api/me", h_me)
    app.router.add_get("/api/accounts", h_accounts)
    app.router.add_post("/api/demo", h_demo)
    app.router.add_post("/api/trade/unlock", h_trade_unlock)
    app.router.add_get("/api/trade/status", h_trade_status)
    app.router.add_post("/api/trade/control", h_trade_control)
    app.router.add_get("/api/trade/history", trade_history_handler)
    app.router.add_post("/auth/logout", h_logout)
    app.router.add_route("OPTIONS", "/{tail:.*}", h_health)
    return app

if __name__ == "__main__":
    print("[boot] sp-auth on :" + str(PORT) + " | client_id=" + CLIENT_ID +
          " | config_ok=" + str(config_ok()), flush=True)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, print=None)
