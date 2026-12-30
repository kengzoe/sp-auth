#!/usr/bin/env python3
"""
SyntheticPulse - Auth & MT5 CFD Bridge v6.0 (Engine v8.0 / render_bot_v2.py compatible)
Updates sp-auth for CFD lot-size trading, dynamic balance tiers, user-controlled manual close,
and a secure per-member MT5 Expert Advisor bridge (/api/mt5/bridge-key, /api/mt5/poll, /api/mt5/report).
"""
import asyncio
import base64
import hashlib
import hmac
import json
import math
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
VAULT_KEY         = os.environ.get("VAULT_KEY", "").strip()
DERIV_CLIENT_ID   = os.environ.get("DERIV_CLIENT_ID", "35g3igfmFoFYpwLXcjbGN")
DERIV_WS_APP_ID   = os.environ.get("DERIV_WS_APP_ID", "1089").strip()
ALLOWED_ORIGIN    = os.environ.get(
    "ALLOWED_ORIGIN",
    "https://syntheticpulse.pro,https://www.syntheticpulse.pro,https://syntheticpulse-web.vercel.app",
).rstrip("/")
PUBLIC_AUTH_URL   = os.environ.get("PUBLIC_AUTH_URL", "https://syntheticpulse.pro/sp-auth").strip().rstrip("/")
DEFAULT_BOT_URL   = os.environ.get("DEFAULT_BOT_URL", "https://syntheticpulse.pro/sp-engine").strip().rstrip("/")
_raw_bot_url      = os.environ.get("BOT_URL", "").strip().rstrip("/")
if _raw_bot_url and not _raw_bot_url.startswith(("http://", "https://")):
    _raw_bot_url = "https://" + _raw_bot_url
BOT_URL           = _raw_bot_url or DEFAULT_BOT_URL
CONTROL_SECRET    = os.environ.get("CONTROL_SECRET", "").strip()
AFFILIATE_TOKEN   = os.environ.get("DERIV_AFFILIATE", "HVVJVPTMA2MA")
PORT              = int(os.environ.get("PORT", "10000"))
ENVIRONMENT       = os.environ.get("ENVIRONMENT", "production").strip().lower()
TRUST_PROXY       = os.environ.get("TRUST_PROXY", "true").strip().lower() == "true"
ADMIN_REQUIRE_MFA = os.environ.get("ADMIN_REQUIRE_MFA", "false").strip().lower() == "true"
MAX_BODY_BYTES    = 64 * 1024  # 64 KiB cap on incoming JSON payloads

DERIV_TOKEN_URL   = "https://auth.deriv.com/oauth2/token"
DERIV_REST        = "https://api.derivws.com/trading/v1/options"
DERIV_WALLETS_URL = "https://api.derivws.com/wallet/v1/wallets"
DERIV_WS_URL      = "wss://ws.derivws.com/websockets/v3"
DEFAULT_REDIRECT  = os.environ.get("DEFAULT_REDIRECT", "https://syntheticpulse.pro/callback.html").strip()
ALLOWED_REDIRECTS = {
    r.strip()
    for r in os.environ.get(
        "ALLOWED_REDIRECTS",
        "https://syntheticpulse.pro/callback.html,https://www.syntheticpulse.pro/callback.html,https://syntheticpulse-web.vercel.app/callback.html",
    ).split(",")
    if r.strip()
}

# Dynamic balance-tier reference (mirrors bot_engine_v2.py & render_bot_v2.py)
ACCOUNT_TIERS = [
    (500.0, None, None, "$500+ (Unlimited)"),
    (200.0, 35.0, 4,    "$200-$499"),
    (100.0, 20.0, 3,    "$100-$199"),
    (50.0,  10.0, 2,    "$50-$99"),
    (0.0,   5.0,  2,    "<$50"),
]
LOCKED_BELOW_100 = ["stpRNG2", "stpRNG3", "stpRNG4", "stpRNG5"]
ALLOWED_SYMBOLS = [
    "R_100", "R_50", "1HZ10V", "R_25", "1HZ75V", "stpRNG5",
    "R_75", "stpRNG4", "R_10", "stpRNG3", "stpRNG2", "1HZ30V",
]
ALLOWED_SYMBOLS_SET = set(ALLOWED_SYMBOLS)
MT5_MIN_LOT_SPECS = {
    "1HZ75V":  {"min_lot": 0.05, "lot_step": 0.01, "max_lot": 20.0,  "contract_size": 1.0},
    "R_50":    {"min_lot": 4.0,  "lot_step": 0.01, "max_lot": 200.0, "contract_size": 1.0},
    "R_10":    {"min_lot": 0.5,  "lot_step": 0.01, "max_lot": 500.0, "contract_size": 1.0},
    "R_100":   {"min_lot": 1.0,  "lot_step": 0.01, "max_lot": 200.0, "contract_size": 1.0},
    "R_75":    {"min_lot": 0.01, "lot_step": 0.01, "max_lot": 50.0,  "contract_size": 1.0},
    "R_25":    {"min_lot": 0.5,  "lot_step": 0.01, "max_lot": 200.0, "contract_size": 1.0},
    "1HZ30V":  {"min_lot": 0.2,  "lot_step": 0.01, "max_lot": 100.0, "contract_size": 1.0},
    "1HZ10V":  {"min_lot": 0.5,  "lot_step": 0.01, "max_lot": 200.0, "contract_size": 1.0},
    "stpRNG2": {"min_lot": 0.1,  "lot_step": 0.1,  "max_lot": 20.0,  "contract_size": 10.0},
    "stpRNG3": {"min_lot": 0.1,  "lot_step": 0.1,  "max_lot": 20.0,  "contract_size": 10.0},
    "stpRNG4": {"min_lot": 0.1,  "lot_step": 0.1,  "max_lot": 20.0,  "contract_size": 10.0},
    "stpRNG5": {"min_lot": 0.1,  "lot_step": 0.1,  "max_lot": 20.0,  "contract_size": 10.0},
}

SESS_TTL, TIER_TTL, BAL_TTL, JWT_TTL = 60, 30, 15, 60
MAX_JWT_CACHE = 2000
MAX_RL_BUCKETS = 8000
PLAN_PRICES = {"test": 5, "operator": 20, "institution": 100}
PLAN_DAYS   = {"test": 7, "operator": 30, "institution": None}
AIRTEL_MERCHANT_CODE = os.environ.get("AIRTEL_MERCHANT_CODE", "7360718").strip() or "7360718"
AIRTEL_TXID_RE = re.compile(r"^[A-Za-z0-9._-]{5,64}$")
CRYPTO_TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
EMAIL_RE       = re.compile(r"^[^\s@<>\"']+@[^\s@<>\"']+\.[^\s@<>\"']{2,}$")
TG_RE          = re.compile(r"^@?[A-Za-z0-9_]{4,32}$")
ADMIN_EMAILS   = {e.strip().lower() for e in os.environ.get("ADMIN_EMAILS", "josephzoe168@gmail.com,athashotonraw@gmail.com,zoekeng12@gmail.com").split(",") if e.strip()}
TELEGRAM_BOT_TOKEN     = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_ADMIN_CHAT_ID = os.environ.get("TELEGRAM_ADMIN_CHAT_ID", "").strip()
LOGINID_RE     = re.compile(r"^[A-Za-z0-9_-]{3,48}$")
MT5_LOGIN_RE   = re.compile(r"^[0-9]{4,24}$")
MT5_SERVER_RE  = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
TICKET_RE      = re.compile(r"^[0-9]{1,32}$")
ORDER_ID_RE    = re.compile(r"^[A-Za-z0-9-]{1,64}$")
TRADE_ID_RE    = re.compile(r"^[A-Za-z0-9-]{1,64}$")
CTRL_CHARS_RE  = re.compile(r"[\x00-\x1f\x7f]")
ALLOWED_ENGINE_ACTIONS = {"start", "resume", "stop", "halt"}
ALLOWED_TRADE_ACTIONS  = {"stop", "halt", "pause", "start", "resume", "restart"}
ALLOWED_MT5_EVENTS     = {"heartbeat", "opened", "floating", "closed", "failed"}
ALLOWED_MT5_STATUSES   = {"disconnected", "pending", "connecting", "connected", "auth_failed", "two_factor_required", "error"}
DEFAULT_MT5_SERVERS    = ("Deriv-Demo", "Deriv-Server", "Deriv-Server-02", "Deriv-Server-03")

if not all([SUPABASE_URL, SUPABASE_KEY]):
    raise SystemExit("Missing SUPABASE_URL / SUPABASE_SERVICE_KEY")

fernet = None
if VAULT_KEY:
    try:
        fernet = Fernet(VAULT_KEY.encode())
    except Exception as exc:
        raise SystemExit(f"Invalid VAULT_KEY format: {type(exc).__name__}")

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


def _clean_text(val, max_len: int = 120) -> str:
    s = CTRL_CHARS_RE.sub("", str(val if val is not None else "")).strip()
    return s[:max_len]


def _finite_float(val, lo=None, hi=None):
    try:
        if isinstance(val, bool):
            return None
        f = float(val)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f):
        return None
    if lo is not None and f < lo:
        return None
    if hi is not None and f > hi:
        return None
    return f


async def _safe_json(request):
    try:
        data = await request.json()
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _client_ip(request) -> str:
    if TRUST_PROXY:
        xri = (request.headers.get("X-Real-IP") or "").strip()
        if xri:
            return xri[:64]
        xff = [p.strip() for p in (request.headers.get("X-Forwarded-For") or "").split(",") if p.strip()]
        if xff:
            return xff[-1][:64]
    return (getattr(request, "remote", None) or "unknown")[:64]


def _allowed_origins() -> list:
    return [o.strip().rstrip("/") for o in ALLOWED_ORIGIN.split(",") if o.strip()]


def tier_info_for_balance(bal: float) -> dict:
    for min_bal, max_risk, max_pos, label in ACCOUNT_TIERS:
        if bal >= min_bal:
            return {
                "label": label,
                "max_risk_usd": max_risk,
                "max_open_positions": max_pos,
                "locked_symbols": LOCKED_BELOW_100 if bal < 100.0 else [],
            }
    return {"label": "<$50", "max_risk_usd": 5.0, "max_open_positions": 2, "locked_symbols": LOCKED_BELOW_100}


def _control_ok(request) -> bool:
    got = (request.headers.get("X-SP-CONTROL") or "").strip()
    return bool(CONTROL_SECRET and got and hmac.compare_digest(got, CONTROL_SECRET))


def _bot_urls():
    return [BOT_URL] if DEFAULT_BOT_URL == BOT_URL else [BOT_URL, DEFAULT_BOT_URL]


async def _engine_request(session: aiohttp.ClientSession, method: str, path: str, json_body=None, headers=None, timeout_sec: float = 12.0):
    last_err = "no_response"
    for base in _bot_urls():
        try:
            async with session.request(method, f"{base}{path}", json=json_body, headers=headers, timeout=aiohttp.ClientTimeout(total=timeout_sec)) as r:
                raw = await r.text()
                try:
                    data = json.loads(raw) if raw else {}
                except Exception:
                    data = {"raw": raw[:200]}
                if r.status == 401:
                    return 401, {"error": "control_secret_mismatch"}, base
                if r.status >= 500 or (r.status == 404 and base != DEFAULT_BOT_URL):
                    last_err = f"HTTP {r.status}"
                    continue
                return r.status, data if isinstance(data, dict) else {"data": data}, base
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
    return 502, {"error": "engine_unreachable", "detail": last_err}, BOT_URL


async def send_tg_alert(session: aiohttp.ClientSession, text: str):
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_ADMIN_CHAT_ID:
        return
    try:
        async with session.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_ADMIN_CHAT_ID, "text": text[:3800], "disable_web_page_preview": True},
            timeout=aiohttp.ClientTimeout(total=6),
        ):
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


def _scrub_member(m: dict) -> dict:
    if not m:
        return m
    out = dict(m)
    out.pop("deriv_token", None)
    pw_enc = out.pop("mt5_password_enc", None)
    bh = out.pop("mt5_bridge_hash", None)
    out["mt5_bridge_connected"] = bool(bh)
    out["mt5_managed_configured"] = bool(pw_enc and out.get("mt5_login") and out.get("mt5_server"))
    out["mt5_status"] = str(out.get("mt5_status") or ("connected" if bh else "disconnected"))
    bal = float(out.get("cfd_balance") if out.get("cfd_balance") is not None else (out.get("balance") or 0))
    out["active_tier"] = tier_info_for_balance(bal)
    return out


_worker_state = {
    "last_roster_poll_ts": 0.0,
    "last_roster_poll_at": None,
    "last_heartbeat_ts": 0.0,
    "last_heartbeat_at": None,
    "roster_count": 0,
}


def _worker_status_summary() -> dict:
    now_ts = time.time()
    poll_ts = float(_worker_state.get("last_roster_poll_ts") or 0.0)
    hb_ts = float(_worker_state.get("last_heartbeat_ts") or 0.0)
    last_ts = max(poll_ts, hb_ts)
    age_sec = int(max(0, now_ts - last_ts)) if last_ts > 0 else None
    online = bool(last_ts > 0 and (now_ts - last_ts) <= 90.0)
    return {
        "online": online,
        "last_seen_at": _worker_state.get("last_heartbeat_at") if hb_ts >= poll_ts else _worker_state.get("last_roster_poll_at"),
        "last_roster_poll_at": _worker_state.get("last_roster_poll_at"),
        "last_heartbeat_at": _worker_state.get("last_heartbeat_at"),
        "age_sec": age_sec,
        "active_workers": int(_worker_state.get("roster_count") or 0),
    }


def _normalize_selected_symbols(raw) -> list:
    if not raw:
        return []
    if isinstance(raw, str):
        items = [x.strip() for x in raw.split(",") if x.strip()]
    elif isinstance(raw, (list, tuple, set)):
        items = [str(x).strip() for x in raw if str(x).strip()]
    else:
        return []
    seen = set()
    out = []
    for sym in items:
        if sym in ALLOWED_SYMBOLS_SET and sym not in seen:
            seen.add(sym)
            out.append(sym)
    return out


def _mt5_managed_summary(m: dict = None) -> dict:
    ws = _worker_status_summary()
    if not m:
        return {
            "configured": False,
            "has_password": False,
            "mt5_login": "",
            "mt5_server": "Deriv-Demo",
            "mt5_account_type": "demo",
            "status": "disconnected",
            "last_error": "",
            "last_heartbeat": None,
            "cfd_balance": 0.0,
            "is_active": False,
            "execution_mode": "managed_mt5",
            "loginid": "",
            "selected_symbols": [],
            "custom_max_risk_usd": None,
            "worker_online": ws["online"],
        }
    has_pw = bool(m.get("mt5_password_enc"))
    mlogin = str(m.get("mt5_login") or "")
    mserver = str(m.get("mt5_server") or "Deriv-Demo")
    mtype = norm_acct_type(m.get("mt5_account_type") or m.get("account_type") or "demo", m.get("user_id") or "")
    sel_syms = _normalize_selected_symbols(m.get("selected_symbols"))
    cmr_raw = m.get("custom_max_risk_usd")
    try:
        cmr = round(float(cmr_raw), 2) if cmr_raw is not None else None
    except (TypeError, ValueError):
        cmr = None
    return {
        "configured": bool(has_pw and mlogin and mserver),
        "has_password": has_pw,
        "mt5_login": mlogin,
        "mt5_server": mserver,
        "mt5_account_type": mtype,
        "status": str(m.get("mt5_status") or "disconnected"),
        "last_error": str(m.get("mt5_last_error") or ""),
        "last_heartbeat": m.get("mt5_last_heartbeat"),
        "cfd_balance": round(float(m.get("cfd_balance") if m.get("cfd_balance") is not None else (m.get("balance") or 0)), 2),
        "is_active": bool(m.get("is_active")),
        "execution_mode": str(m.get("mt5_execution_mode") or "managed_mt5"),
        "loginid": str(m.get("user_id") or ""),
        "selected_symbols": sel_syms,
        "custom_max_risk_usd": cmr,
        "worker_online": ws["online"],
    }


def _is_missing_column_err(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "42703" in msg or "pgrst204" in msg or "does not exist" in msg or "could not find" in msg


# ── STORE ─────────────────────────────────────────────────────────────
class Store:
    def __init__(self, session: aiohttp.ClientSession):
        self.s = session

    def _h(self, extra=None):
        h = {"apikey": SUPABASE_KEY, "Authorization": f"Bearer {SUPABASE_KEY}", "Content-Type": "application/json"}
        if extra:
            h.update(extra)
        return h

    async def _req(self, method, path, data=None, prefer=None):
        headers = self._h({"Prefer": prefer} if prefer else None)
        async with self.s.request(method, f"{SUPABASE_URL}/rest/v1/{path}", json=data, headers=headers, timeout=HTTP) as r:
            if r.status >= 300:
                raise RuntimeError(f"db {r.status}: {await r.text()}")
            if method == "GET" or (prefer and "return=representation" in prefer):
                return await r.json()
            return None

    async def rows(self, path):
        return await self._req("GET", path) or []

    async def one(self, path):
        res = await self.rows(path)
        return res[0] if res else None

    async def insert(self, table, row):
        out = await self._req("POST", table, row, "return=representation")
        return out[0] if out else None

    async def update(self, table, query, patch):
        await self._req("PATCH", f"{table}?{query}", patch)
        return True

    async def upsert(self, table, row, on_conflict):
        await self._req("POST", f"{table}?on_conflict={on_conflict}", row, "resolution=merge-duplicates,return=representation")
        return True

    async def rpc(self, fn, args):
        try:
            async with self.s.post(f"{SUPABASE_URL}/rest/v1/rpc/{fn}", json=args, headers=self._h(), timeout=HTTP) as r:
                return r.status in (200, 204)
        except Exception:
            return False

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
        return await self.rows(f"sp_orders?user_id=eq.{urlq(str(uid), safe='')}&status=eq.approved&order=approved_at.asc,created_at.asc&limit=30&select=*")

    async def tier_of(self, uid):
        p = await self.safe_profile_select(uid) if uid else None
        return (p or {}).get("tier") or "guest"

    async def links(self, uid):
        return await self.rows(f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&select=deriv_loginid,is_primary")

    async def member(self, loginid):
        return await self.one(f"sp_members?user_id=eq.{urlq(loginid, safe='')}&select=*&limit=1")

    async def member_by_bridge_hash(self, bhash: str):
        return await self.one(f"sp_members?mt5_bridge_hash=eq.{urlq(bhash, safe='')}&select=*&limit=1")

    async def upsert_member(self, row):
        return await self.upsert("sp_members", row, "user_id")

    async def upsert_link(self, uid, loginid, primary):
        return await self.upsert("sp_deriv_links", {"user_id": uid, "deriv_loginid": loginid, "is_primary": primary}, "user_id,deriv_loginid")

    async def set_active(self, loginid, active):
        return await self.update("sp_members", f"user_id=eq.{urlq(loginid, safe='')}", {"is_active": bool(active)})

    async def set_balance(self, loginid, bal):
        return await self.update("sp_members", f"user_id=eq.{urlq(loginid, safe='')}", {"balance": round(bal, 2)})

    async def set_primary(self, uid, loginid):
        u_q, l_q = urlq(uid, safe=""), urlq(loginid, safe="")
        await self.update("sp_deriv_links", f"user_id=eq.{u_q}", {"is_primary": False})
        await self.update("sp_deriv_links", f"user_id=eq.{u_q}&deriv_loginid=eq.{l_q}", {"is_primary": True})

    async def trades(self, loginid, limit=500):
        return await self.rows(f"member_trades?member_id=eq.{urlq(loginid, safe='')}&order=opened_at.desc&limit={limit}&select=*")

    async def trades_paged(self, loginid, since_iso=None, limit=500, offset=0):
        q = f"member_trades?member_id=eq.{urlq(loginid, safe='')}"
        if since_iso:
            s_q = urlq(since_iso, safe="")
            q += f"&or=(closed_at.gte.{s_q},opened_at.gte.{s_q})"
        return await self.rows(f"{q}&order=opened_at.desc&limit={int(limit)}&offset={int(offset)}&select=*")

    async def trade_by_id(self, rid):
        return await self.one(f"member_trades?id=eq.{urlq(str(rid), safe='')}&select=*&limit=1")

    async def user_orders(self, uid, limit=50):
        return await self.rows(f"sp_orders?user_id=eq.{urlq(str(uid), safe='')}&order=created_at.desc&limit={limit}&select=*")

    async def auth_email(self, uid):
        try:
            async with self.s.get(f"{SUPABASE_URL}/auth/v1/users/{urlq(uid, safe='')}", headers=self._h(), timeout=HTTP) as r:
                return ((await r.json()).get("email") or "").lower() if r.status == 200 else ""
        except Exception:
            return ""


# ── CACHES & RATE LIMIT ───────────────────────────────────────────────
_sess_cache, _tier_cache, _bal_cache, _jwt_cache, _admin_email_cache, _RL_BUCKETS = {}, {}, {}, {}, {}, {}


def cache_get(d, k, ttl):
    hit = d.get(k)
    return hit[0] if (hit and (time.time() - hit[1]) < ttl) else None


def cache_put(d, k, v):
    d[k] = (v, time.time())


def _jwt_cache_put(tok_hash: str, user_obj: dict):
    if len(_jwt_cache) >= MAX_JWT_CACHE:
        oldest_k = min(_jwt_cache, key=lambda k: _jwt_cache[k][1])
        _jwt_cache.pop(oldest_k, None)
    _jwt_cache[tok_hash] = (user_obj, time.time())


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


def _request_jwt_hash(request) -> str:
    raw = request.headers.get("X-SP-JWT", "").strip() or request.headers.get("Authorization", "").strip()
    if raw.startswith("Bearer "):
        raw = raw[7:].strip()
    return sha(raw) if raw else ""


_last_rl_prune = 0.0


def _prune_rl_buckets(t: float):
    global _last_rl_prune
    if (t - _last_rl_prune) < 60.0 and len(_RL_BUCKETS) < MAX_RL_BUCKETS:
        return
    _last_rl_prune = t
    cutoff = t - 60.0
    expired = [k for k, vals in _RL_BUCKETS.items() if not vals or vals[-1] <= cutoff]
    for k in expired:
        _RL_BUCKETS.pop(k, None)
    if len(_RL_BUCKETS) > MAX_RL_BUCKETS:
        oldest = sorted(_RL_BUCKETS.items(), key=lambda kv: kv[1][-1] if kv[1] else 0)[: len(_RL_BUCKETS) - MAX_RL_BUCKETS // 2]
        for k, _ in oldest:
            _RL_BUCKETS.pop(k, None)


def _rate_limit_check(request):
    if request.method == "OPTIONS" or request.path in ("/", "/health") or request.path.startswith("/internal/"):
        return None
    if request.path.startswith("/api/mt5/worker/"):
        bucket, limit = "mt5worker", 360
    elif request.path == "/api/mt5/credentials":
        bucket, limit = "mt5cred", 12
    elif request.path.startswith("/api/mt5/"):
        if request.path == "/api/mt5/bridge-key":
            bucket, limit = "mt5key", 10
        else:
            bucket, limit = "mt5", 180
    elif request.path.startswith("/api/admin/"):
        bucket, limit = "admin", 45
    elif request.method == "POST" and request.path in ("/auth/exchange", "/api/orders", "/api/token-link", "/api/trade/close", "/api/link/revoke"):
        bucket, limit = "strict", 15
    else:
        bucket, limit = "api", 120
    ip = _client_ip(request)
    key = f"{bucket}:{ip}"
    t = time.time()
    _prune_rl_buckets(t)
    arr = [ts for ts in _RL_BUCKETS.get(key, []) if ts > t - 60.0]
    if len(arr) >= limit:
        _RL_BUCKETS[key] = arr
        return max(1, int(60 - (t - arr[0]) + 0.99))
    arr.append(t)
    _RL_BUCKETS[key] = arr
    return None


@web.middleware
async def cors(request, handler):
    origin = request.headers.get("Origin", "").rstrip("/")
    allowed = _allowed_origins()
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        ra = _rate_limit_check(request)
        if ra is not None:
            resp = web.json_response({"error": "rate_limited", "retry_after": ra}, status=429, headers={"Retry-After": str(ra)})
        else:
            try:
                resp = await handler(request)
            except web.HTTPException as e:
                resp = e
            except Exception as e:
                log("ERROR", "handler exception", path=request.path, err=type(e).__name__, detail=str(e)[:200])
                resp = web.json_response({"error": "internal_error"}, status=500)
    if request.path in ("/", "/health") and request.method in ("GET", "OPTIONS"):
        resp.headers["Access-Control-Allow-Origin"] = "*"
    elif origin and origin in allowed:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "false"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-SP-User-Id, X-SP-JWT, X-SP-CONTROL, X-SP-BRIDGE-KEY"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    resp.headers["Vary"] = "Origin"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    resp.headers["X-XSS-Protection"] = "0"
    return resp


# ── AUTH HELPERS ──────────────────────────────────────────────────────
def entitled(tier):
    return tier in ("test", "operator", "institution")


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
        async with session.get(f"{SUPABASE_URL}/auth/v1/user", timeout=HTTP, headers={"Authorization": f"Bearer {tok}", "apikey": SUPABASE_ANON_KEY or SUPABASE_KEY}) as r:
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
    if auth.startswith("Bearer "):
        tok = auth[7:].strip()
        if tok:
            th = sha(tok)
            row = cache_get(_sess_cache, th, SESS_TTL)
            if row is None:
                row = await store.one(f"sp_sessions?token_hash=eq.{th}&select=*&limit=1")
                if row and parse_iso(row["expires_at"]) > now():
                    cache_put(_sess_cache, th, row)
                else:
                    row = None
            if row:
                jwt = request.headers.get("X-SP-JWT", "").strip()
                if jwt:
                    user, _ = await supabase_user(store.s, jwt)
                    if user and row.get("sp_user_id") and user.get("id") != row.get("sp_user_id"):
                        return None
                return row
    # Fallback for paid managed-MT5 users authenticated via Supabase JWT (no Deriv OAuth required)
    jwt = (request.headers.get("X-SP-JWT") or "").strip()
    if not jwt and auth.startswith("Bearer "):
        cand = auth[7:].strip()
        if cand.count(".") == 2:
            jwt = cand
    if jwt:
        user, _ = await supabase_user(store.s, jwt)
        if user and user.get("id"):
            return {
                "token_hash": "",
                "sp_user_id": user["id"],
                "accounts": [],
                "token_enc": "",
                "auth_mode": "supabase_jwt",
            }
    return None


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
    if not loginid and uid:
        links = await store.links(uid)
        prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None)
        loginid = prim or (links[0]["deriv_loginid"] if links else "")
    if not uid and loginid:
        link = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(loginid, safe='')}&select=user_id&limit=1")
        uid = (link or {}).get("user_id")
    return loginid, uid, await tier_cached(store, uid)


async def push_engine(session, loginid="", active=None, reload=False):
    if not CONTROL_SECRET:
        return
    payload = {"loginid": loginid}
    if active is not None:
        payload["active"] = bool(active)
    if reload:
        payload["reload"] = True
    await _engine_request(session, "POST", "/internal/member", json_body=payload, headers={"X-SP-CONTROL": CONTROL_SECRET}, timeout_sec=10.0)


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


async def _is_admin_uid(store: Store, uid: str, user: dict = None, prof: dict = None) -> bool:
    if user and is_admin_user(user, prof):
        return True
    if bool((prof or {}).get("is_admin")):
        return True
    if not uid:
        return False
    cached = cache_get(_admin_email_cache, uid, 300)
    if cached is not None:
        return bool(cached)
    email = ((user or {}).get("email") or "").strip().lower()
    if not email:
        email = (await store.auth_email(uid) or "").strip().lower()
    is_adm = bool(email and email in ADMIN_EMAILS)
    cache_put(_admin_email_cache, uid, is_adm)
    return is_adm


async def compute_subscription(store: Store, uid: str, prof: dict = None, user: dict = None) -> dict:
    if not uid:
        return {"tier": "guest", "expires_at": None, "hours_left": None, "expiring_soon": False, "expired": False, "lifetime": False, "unlimited": False, "demo_only": False}
    prof = prof or (await store.safe_profile_select(uid)) or {}
    # The 3 designated admin emails (or profiles with is_admin=true) always have unlimited bot access
    if await _is_admin_uid(store, uid, user=user, prof=prof):
        return {"tier": "institution", "expires_at": None, "hours_left": None, "expiring_soon": False, "expired": False, "lifetime": True, "unlimited": True, "demo_only": False, "is_admin": True}
    tier = (prof.get("tier") or "guest").lower()
    if tier == "institution":
        return {"tier": "institution", "expires_at": None, "hours_left": None, "expiring_soon": False, "expired": False, "lifetime": True, "unlimited": True, "demo_only": False}
    if tier not in ("test", "operator"):
        return {"tier": "guest", "expires_at": None, "hours_left": None, "expiring_soon": False, "expired": False, "lifetime": False, "unlimited": False, "demo_only": False}
    demo_only = (tier == "test")
    raw_exp = prof.get("tier_expires_at")
    if not raw_exp:
        return {"tier": tier, "expires_at": None, "hours_left": None, "expiring_soon": False, "expired": False, "lifetime": False, "unlimited": False, "demo_only": demo_only}
    exp_dt = parse_iso(raw_exp)
    secs_left = (exp_dt - now()).total_seconds()
    if secs_left <= 0:
        await store.safe_update_profile_expiry(uid, "guest", iso(exp_dt))
        for l in await store.links(uid):
            if l.get("deriv_loginid"):
                await store.set_active(l["deriv_loginid"], False)
                asyncio.create_task(push_engine(store.s, l["deriv_loginid"], active=False, reload=True))
        cache_drop(uid=uid)
        return {"tier": "guest", "expires_at": iso(exp_dt), "hours_left": 0.0, "expiring_soon": False, "expired": True, "lifetime": False, "unlimited": False, "demo_only": False}
    return {"tier": tier, "expires_at": iso(exp_dt), "hours_left": round(secs_left / 3600.0, 1), "expiring_soon": secs_left <= 48 * 3600, "expired": False, "lifetime": False, "unlimited": False, "demo_only": demo_only}


def _jwt_aal(auth_token: str) -> str:
    tok = (auth_token or "").strip()
    if tok.startswith("Bearer "):
        tok = tok[7:].strip()
    parts = tok.split(".")
    if len(parts) < 2:
        return "aal1"
    try:
        seg = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
        return str(json.loads(base64.urlsafe_b64decode(seg.encode()).decode()).get("aal") or "aal1").lower()
    except Exception:
        return "aal1"


def _user_has_verified_mfa(user: dict) -> bool:
    return any(isinstance(f, dict) and str(f.get("status") or "").lower() == "verified" for f in (user or {}).get("factors") or [])


def is_email_confirmed(user: dict) -> bool:
    return bool((user or {}).get("email_confirmed_at") or (user or {}).get("confirmed_at"))


def is_admin_user(user: dict, prof: dict = None) -> bool:
    if not is_email_confirmed(user):
        return False
    if bool((prof or {}).get("is_admin")):
        return True
    email = ((user or {}).get("email") or "").strip().lower()
    return bool(email and email in ADMIN_EMAILS)


# ── DERIV OAUTH & ACCOUNT PROVISIONING ────────────────────────────────
def _deriv_hdrs(token: str, with_app_id: bool = False) -> dict:
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if with_app_id and DERIV_CLIENT_ID:
        h["Deriv-App-ID"] = DERIV_CLIENT_ID
    return h


async def _fetch_deriv_options(session, token: str):
    for use_app_id in (False, True):
        try:
            async with session.get(
                f"{DERIV_REST}/accounts",
                headers=_deriv_hdrs(token, use_app_id),
                timeout=HTTP,
            ) as r:
                if r.status == 200:
                    data = await r.json()
                    rows = data.get("data") or data.get("accounts") or []
                    out = [
                        {
                            "account_id": str(a.get("account_id") or ""),
                            "balance": float(a.get("balance") or 0),
                            "currency": str(a.get("currency") or "USD"),
                            "account_type": norm_acct_type(a.get("account_type", "demo"), str(a.get("account_id") or "")),
                            "status": str(a.get("status") or "active"),
                            "category": "options",
                            "label": "Options",
                        }
                        for a in rows if a.get("account_id")
                    ]
                    return True, out, None
                if r.status in (401, 403):
                    if not use_app_id:
                        continue
                    return False, [], "token_revoked"
                if r.status == 400 and not use_app_id:
                    continue
                return False, [], f"deriv_http_{r.status}"
        except Exception as e:
            return False, [], f"deriv_transport: {e}"
    return False, [], "token_revoked"


async def _fetch_deriv_wallets(session, token: str):
    """Opportunistically query GET /wallet/v1/wallets (requires `payment` scope on OAuth/PAT)."""
    for use_app_id in (False, True):
        try:
            async with session.get(
                f"{DERIV_WALLETS_URL}?conversion_currency=USD",
                headers=_deriv_hdrs(token, use_app_id),
                timeout=HTTP,
            ) as r:
                if r.status == 200:
                    data = await r.json()
                    raw_list = data.get("data") or data.get("wallets") or []
                    if isinstance(raw_list, dict):
                        raw_list = raw_list.get("wallets") or raw_list.get("items") or []
                    wallets = []
                    for w in raw_list:
                        if not isinstance(w, dict):
                            continue
                        wid = str(w.get("wallet_id") or w.get("id") or w.get("account_id") or "").strip()
                        cur = str(w.get("currency") or "USD").upper()
                        wtype = str(w.get("wallet_type") or w.get("type") or cur).strip()
                        bal = float(w.get("converted_balance") if w.get("converted_balance") is not None else (w.get("balance") or w.get("available_balance") or 0))
                        is_demo = bool(w.get("is_virtual")) or "demo" in str(w.get("account_type") or wtype).lower()
                        wallets.append({
                            "account_id": wid or f"WLT_{cur}",
                            "balance": round(bal, 2),
                            "currency": cur,
                            "account_type": "demo" if is_demo else "real",
                            "status": str(w.get("status") or "active"),
                            "category": "wallet",
                            "label": f"{cur} Wallet",
                        })
                    return True, wallets, False
                if r.status == 403:
                    return False, [], True
                if r.status == 401 and not use_app_id:
                    continue
                return False, [], False
        except Exception:
            return False, [], False
    return False, [], False


async def _fetch_deriv_ws_accounts(session, token: str):
    """Query legacy Deriv WebSocket API tokens (app_id) for Options + MT5 CFD accounts."""
    if not DERIV_WS_APP_ID.isdigit():
        return False, []
    try:
        async with session.ws_connect(f"{DERIV_WS_URL}?app_id={DERIV_WS_APP_ID}", timeout=15) as ws:
            await ws.send_json({"authorize": token, "req_id": 1})
            auth_msg = await asyncio.wait_for(ws.receive_json(), timeout=12)
            if "error" in auth_msg or not isinstance(auth_msg.get("authorize"), dict):
                return False, []
            auth = auth_msg["authorize"]
            out = []
            cur_lid = str(auth.get("loginid") or "")
            for a in auth.get("account_list") or []:
                lid = str(a.get("loginid") or "")
                if not lid:
                    continue
                is_virt = bool(a.get("is_virtual"))
                out.append({
                    "account_id": lid,
                    "balance": float(auth.get("balance") or 0) if lid == cur_lid else float(a.get("balance") or 0),
                    "currency": str(a.get("currency") or auth.get("currency") or "USD"),
                    "account_type": "demo" if is_virt else "real",
                    "status": "disabled" if a.get("is_disabled") else "active",
                    "category": "options",
                    "label": "Options",
                })
            try:
                await ws.send_json({"mt5_login_list": 1, "req_id": 2})
                mt_msg = await asyncio.wait_for(ws.receive_json(), timeout=10)
                for mt in mt_msg.get("mt5_login_list") or []:
                    mlid = str(mt.get("display_login") or mt.get("login") or "").strip()
                    if not mlid:
                        continue
                    is_demo = "demo" in str(mt.get("account_type") or "").lower()
                    out.append({
                        "account_id": f"MT5:{mlid}",
                        "balance": round(float(mt.get("balance") or 0), 2),
                        "currency": str(mt.get("currency") or "USD"),
                        "account_type": "demo" if is_demo else "real",
                        "status": str(mt.get("status") or "active"),
                        "category": "cfd",
                        "label": f"MT5 {str(mt.get('sub_account_type') or 'CFD').upper()}",
                    })
            except Exception:
                pass
            return bool(out), out
    except Exception:
        return False, []


async def deriv_accounts_full(session, token, include_wallets: bool = True, allow_ws_fallback: bool = True):
    opt_task = _fetch_deriv_options(session, token)
    wlt_task = _fetch_deriv_wallets(session, token) if include_wallets else asyncio.sleep(0, result=(False, [], False))
    (opt_ok, opt_rows, opt_err), (_w_ok, wlt_rows, wallets_scope_missing) = await asyncio.gather(opt_task, wlt_task)

    meta = {"wallets_scope_missing": wallets_scope_missing}
    if opt_ok:
        combined = list(opt_rows) + list(wlt_rows)
        return True, combined, None, meta

    if allow_ws_fallback:
        ws_ok, ws_rows = await _fetch_deriv_ws_accounts(session, token)
        if ws_ok and ws_rows:
            return True, ws_rows, None, meta

    return False, [], opt_err or "deriv_unreachable", meta


def _trading_accounts(accounts: list) -> list:
    trading = [
        a for a in (accounts or [])
        if str(a.get("category") or "options") == "options" and LOGINID_RE.fullmatch(str(a.get("account_id") or ""))
    ]
    return trading


def _summarize_balances(accounts: list, member_rows: list = None) -> dict:
    options_bal = round(sum(float(a.get("balance") or 0) for a in accounts if str(a.get("category") or "options") == "options"), 2)
    wallet_bal = round(sum(float(a.get("balance") or 0) for a in accounts if a.get("category") == "wallet"), 2)
    cfd_entries = [a for a in accounts if a.get("category") == "cfd"]
    if cfd_entries:
        cfd_bal = round(sum(float(a.get("balance") or 0) for a in cfd_entries), 2)
    else:
        cfd_bal = round(sum(float(m.get("cfd_balance") or 0) for m in (member_rows or []) if m.get("cfd_balance") is not None), 2)
    return {
        "options_balance": options_bal,
        "wallet_balance": wallet_bal,
        "cfd_balance": cfd_bal,
        "total_balance": round(options_bal + wallet_bal + cfd_bal, 2),
    }


async def exchange_code(session, code, verifier, redirect_uri):
    async with session.post(DERIV_TOKEN_URL, data={"grant_type": "authorization_code", "client_id": DERIV_CLIENT_ID, "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier}, timeout=HTTP) as r:
        d = await r.json()
        if r.status != 200:
            raise RuntimeError(d.get("error_description") or d.get("error") or "exchange_failed")
        return d["access_token"], int(d.get("expires_in", 3600))


async def provision(store: Store, uid, token_enc, accounts):
    trading = _trading_accounts(accounts)
    if not uid or not trading:
        return
    tier = await tier_cached(store, uid)
    existing_links = await store.links(uid)
    cur_prim = next((l["deriv_loginid"] for l in existing_links if l.get("is_primary")), None)
    prim = cur_prim or trading[0]["account_id"]
    for a in trading:
        lid = a["account_id"]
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


async def claim_accounts_for_user(store: Store, uid: str, accounts: list):
    lids = [a["account_id"] for a in _trading_accounts(accounts)]
    if uid and lids:
        inlist = ",".join(f'"{x}"' for x in lids)
        existing = await store.rows(f"sp_deriv_links?deriv_loginid=in.({inlist})&select=user_id")
        owners = {x.get("user_id") for x in existing if x.get("user_id")}
        if owners and uid not in owners:
            return lids, web.json_response({"linked": False, "reason": "accounts_linked_elsewhere", "detail": "This Deriv login is linked to another SyntheticPulse account."}, status=409)
    return lids, None


# ── HTTP HANDLERS ─────────────────────────────────────────────────────
async def health_handler(_):
    return web.json_response({
        "status": "ok",
        "service": "sp-auth",
        "version": "6.3",
        "engine_compat": "8.1",
        "instrument": "CFD",
        "managed_mt5": True,
        "worker_status": _worker_status_summary(),
    })


async def exchange_handler(request):
    if not fernet:
        return web.json_response({"error": "server_misconfigured"}, status=500)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    code, verifier = _clean_text(body.get("code"), 512), _clean_text(body.get("code_verifier"), 256)
    redirect_uri = _clean_text(body.get("redirect_uri") or DEFAULT_REDIRECT, 256)
    if redirect_uri not in ALLOWED_REDIRECTS or not code or len(verifier) < 43:
        return web.json_response({"error": "bad_request"}, status=400)
    session, store = request.app["http"], Store(request.app["http"])
    user, auth_status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=auth_status)
    uid = user["id"]
    try:
        token, expires_in = await exchange_code(session, code, verifier, redirect_uri)
    except Exception as e:
        log("WARN", "deriv exchange failed", uid=uid, err=type(e).__name__)
        return web.json_response({"error": "exchange_failed", "linked": False}, status=502)
    ok, accounts, err, meta = await deriv_accounts_full(session, token)
    if not ok or not accounts:
        log("WARN", "deriv accounts fetch failed", uid=uid, err=str(err)[:120])
        return web.json_response({"error": "deriv_unreachable" if not ok else "no_deriv_account", "linked": False, "affiliate_token": AFFILIATE_TOKEN}, status=502 if not ok else 200)
    lids, conflict = await claim_accounts_for_user(store, uid, accounts)
    if conflict:
        return conflict
    sess_tok = secrets.token_urlsafe(32)
    exp = now() + timedelta(seconds=max(300, min(86400 * 30, int(expires_in or 3600))))
    enc = fernet.encrypt(token.encode()).decode()
    await store.insert("sp_sessions", {"token_hash": sha(sess_tok), "token_enc": enc, "expires_at": iso(exp), "accounts": accounts, "accounts_fetched_at": iso(now()), "sp_user_id": uid})
    await provision(store, uid, enc, accounts)
    for lid in lids:
        asyncio.create_task(push_engine(session, lid, reload=True))
    trading = _trading_accounts(accounts)
    primary_id = trading[0]["account_id"] if trading else accounts[0]["account_id"]
    return web.json_response({
        "linked": True,
        "session": sess_tok,
        "expires_at": iso(exp),
        "accounts": accounts,
        "user_id": primary_id,
        "tier": await tier_cached(store, uid),
        "wallets_scope_missing": bool(meta.get("wallets_scope_missing")),
        "summary": _summarize_balances(accounts),
    })


async def token_link_handler(request):
    if not fernet:
        return web.json_response({"error": "server_misconfigured"}, status=500)
    session, store = request.app["http"], Store(request.app["http"])
    user, status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "unauthorized"}, status=status)
    uid = user["id"]
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    token = _clean_text(body.get("token"), 256)
    if not token or len(token) < 8 or any(c.isspace() for c in token):
        return web.json_response({"error": "invalid_token"}, status=400)
    ok, accounts, err, meta = await deriv_accounts_full(session, token)
    if not ok or not accounts:
        log("WARN", "deriv token link failed", uid=uid, err=str(err)[:120])
        return web.json_response({"error": "deriv_invalid_token"}, status=400)
    lids, conflict = await claim_accounts_for_user(store, uid, accounts)
    if conflict:
        return conflict
    enc = fernet.encrypt(token.encode()).decode()
    sess_tok = secrets.token_urlsafe(32)
    exp = now() + timedelta(days=30)
    await store.insert("sp_sessions", {"token_hash": sha(sess_tok), "token_enc": enc, "expires_at": iso(exp), "accounts": accounts, "accounts_fetched_at": iso(now()), "sp_user_id": uid})
    await provision(store, uid, enc, accounts)
    for lid in lids:
        asyncio.create_task(push_engine(session, lid, reload=True))
    trading = _trading_accounts(accounts)
    primary_id = trading[0]["account_id"] if trading else accounts[0]["account_id"]
    return web.json_response({
        "linked": True,
        "session": sess_tok,
        "expires_at": iso(exp),
        "accounts": accounts,
        "user_id": primary_id,
        "tier": await tier_cached(store, uid),
        "wallets_scope_missing": bool(meta.get("wallets_scope_missing")),
        "summary": _summarize_balances(accounts),
    })


async def profile_handler(request):
    session = request.app["http"]
    user, status = await supabase_user(session, request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "no_session"}, status=status)
    store = Store(session)
    uid = user["id"]
    prof, links = await asyncio.gather(
        store.safe_profile_select(uid),
        store.links(uid),
    )
    prof = prof or {}
    sub = await compute_subscription(store, uid, prof, user=user)
    prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None) or (links[0]["deriv_loginid"] if links else None)
    mt5_row = None
    if prim:
        try:
            mt5_row = await store.member(prim)
        except Exception:
            mt5_row = None
    is_adm = bool(sub.get("is_admin") or is_admin_user(user, prof))
    mt5_sum = _mt5_managed_summary(mt5_row)
    return web.json_response({
        "id": uid, "email": user.get("email") or "", "display_name": prof.get("display_name") or user.get("email") or "",
        "tier": sub["tier"], "subscription": sub, "is_admin": is_adm,
        "unlimited": bool(sub.get("unlimited")),
        "demo_only": bool(sub.get("demo_only")),
        "email_verified": is_email_confirmed(user), "mfa_enabled": _user_has_verified_mfa(user),
        "aal": _jwt_aal(request.headers.get("Authorization", "")),
        "links": links, "linked": bool(links), "deriv_reachable": True,
        "mt5_managed": mt5_sum,
        "selected_symbols": mt5_sum.get("selected_symbols") or [],
        "worker_status": _worker_status_summary(),
    })


async def _refresh_live_accounts_for_session(session, store: Store, row: dict, force: bool = False):
    th = row.get("token_hash") or ""
    if not force and th:
        cached = cache_get(_bal_cache, th, BAL_TTL)
        if cached is not None:
            return cached

    uid = row.get("sp_user_id") or ""
    accounts = list(row.get("accounts") or [])
    token_expired = False
    wallets_scope_missing = False
    deriv_reachable = True
    bal_error = None

    token_enc = row.get("token_enc") or ""
    if fernet and token_enc:
        try:
            raw_tok = fernet.decrypt(token_enc.encode()).decode()
        except Exception:
            raw_tok = ""
        if raw_tok:
            ok, fresh_accounts, err, meta = await deriv_accounts_full(session, raw_tok)
            wallets_scope_missing = bool(meta.get("wallets_scope_missing"))
            if ok and fresh_accounts:
                accounts = fresh_accounts
                fetched_iso = iso(now())
                row["accounts"] = accounts
                row["accounts_fetched_at"] = fetched_iso
                if th:
                    cache_put(_sess_cache, th, row)
                    asyncio.create_task(store.update("sp_sessions", f"token_hash=eq.{th}", {"accounts": accounts, "accounts_fetched_at": fetched_iso}))
                for a in _trading_accounts(accounts):
                    asyncio.create_task(store.set_balance(a["account_id"], float(a.get("balance") or 0)))
            elif err == "token_revoked":
                token_expired = True
                bal_error = "Deriv session expired (~1h limit). Reconnect Deriv via OAuth to refresh account balances."
            elif err and str(err).startswith("deriv_transport"):
                deriv_reachable = False
                bal_error = "Deriv temporarily unreachable; showing last synced balances."

    try:
        member_rows = await store.rows(
            f"sp_members?sp_user_id=eq.{urlq(uid, safe='')}&select=user_id,balance,cfd_balance,currency,account_type,mt5_login,mt5_server,mt5_account_type,mt5_status,mt5_last_error,mt5_last_heartbeat,mt5_password_enc,mt5_bridge_hash"
        ) if uid else []
    except Exception:
        member_rows = await store.rows(
            f"sp_members?sp_user_id=eq.{urlq(uid, safe='')}&select=user_id,balance,cfd_balance,currency,account_type,mt5_login,mt5_bridge_hash"
        ) if uid else []
    mem_by_lid = {m["user_id"]: m for m in member_rows if m.get("user_id")}

    # Sync latest member balance & inject CFD / MT5 Managed or EA Bridge rows if not returned by Deriv REST/WS
    has_cfd_cat = any(a.get("category") == "cfd" for a in accounts)
    enriched = []
    for a in accounts:
        item = dict(a)
        if not item.get("category"):
            item["category"] = "options"
        if item["category"] == "options" and item.get("account_id") in mem_by_lid:
            db_bal = mem_by_lid[item["account_id"]].get("balance")
            if db_bal is not None and token_expired:
                item["balance"] = float(db_bal)
        enriched.append(item)

    if not has_cfd_cat:
        for m in member_rows:
            if m.get("cfd_balance") is not None or m.get("mt5_login"):
                mlabel = str(m.get("mt5_login") or m.get("user_id") or "").strip()
                mstatus = str(m.get("mt5_status") or ("active" if (m.get("mt5_bridge_hash") or m.get("mt5_password_enc")) else "reported"))
                enriched.append({
                    "account_id": f"MT5:{mlabel}",
                    "balance": round(float(m.get("cfd_balance") or 0), 2),
                    "currency": str(m.get("currency") or "USD"),
                    "account_type": norm_acct_type(m.get("mt5_account_type") or m.get("account_type", "demo"), m.get("user_id", "")),
                    "status": mstatus,
                    "category": "cfd",
                    "label": str(m.get("mt5_server") or "CFDs / MT5"),
                })

    summary = _summarize_balances(enriched, member_rows)
    res = {
        "accounts": enriched,
        "summary": summary,
        "token_expired": token_expired,
        "wallets_scope_missing": wallets_scope_missing,
        "deriv_reachable": deriv_reachable,
        "error": bal_error,
    }
    if th:
        cache_put(_bal_cache, th, res)
    return res


async def accounts_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    uid = row.get("sp_user_id") or ""
    force = request.query.get("refresh", "") in ("1", "true", "yes")
    links, tier, live = await asyncio.gather(
        store.links(uid) if uid else asyncio.sleep(0, result=[]),
        tier_cached(store, uid),
        _refresh_live_accounts_for_session(session, store, row, force=force),
    )
    accounts = live["accounts"]
    return web.json_response({
        "linked": bool(accounts),
        "deriv_reachable": live["deriv_reachable"],
        "token_expired": live["token_expired"],
        "wallets_scope_missing": live["wallets_scope_missing"],
        "error": live["error"],
        "summary": live["summary"],
        "accounts": accounts,
        "links": links,
        "tier": tier,
        "fetched_at": iso(now()),
    })


async def private_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    links, sub = await asyncio.gather(
        store.links(uid) if uid else asyncio.sleep(0, result=[]),
        compute_subscription(store, uid) if uid else asyncio.sleep(0, result={"tier": tier, "expired": False, "demo_only": tier == "test", "unlimited": tier == "institution"}),
    )
    tier = sub["tier"]
    prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None) or loginid
    try:
        tlim = min(500, max(0, int(request.query.get("trades_limit", "80"))))
    except ValueError:
        tlim = 80
    raw_member, trades = await asyncio.gather(
        store.member(prim) if prim else asyncio.sleep(0, result=None),
        store.trades(prim, tlim) if (prim and tlim > 0) else asyncio.sleep(0, result=[]),
    )
    member = _scrub_member(raw_member) if raw_member else None
    mt5_sum = _mt5_managed_summary(raw_member)
    return web.json_response({
        "member": member,
        "mt5_managed": mt5_sum,
        "selected_symbols": mt5_sum.get("selected_symbols") or [],
        "trades": trades,
        "tier": tier,
        "subscription": sub,
        "unlimited": bool(sub.get("unlimited")),
        "demo_only": bool(sub.get("demo_only")),
        "loginid": prim,
        "deriv_reachable": True,
        "can_trade": entitled(tier) and not sub.get("expired"),
        "worker_status": _worker_status_summary(),
        "account_tiers": [{"min": mn, "max_risk_usd": mr, "max_pos": mp, "label": lb} for mn, mr, mp, lb in ACCOUNT_TIERS],
        "locked_below_100": LOCKED_BELOW_100,
        "allowed_symbols": ALLOWED_SYMBOLS,
        "fetched_at": iso(now()),
    })


async def trade_control_handler(request):
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False, "demo_only": tier == "test"}
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    action = _clean_text(body.get("action"), 24).lower()
    if action not in ALLOWED_TRADE_ACTIONS:
        return web.json_response({"error": "unknown_action"}, status=400)
    active = action in ("start", "resume", "restart")
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    mem = await store.member(target) or {}
    acct_type = norm_acct_type(mem.get("mt5_account_type") or mem.get("account_type") or "demo", target)
    if active and sub.get("demo_only") and acct_type == "real":
        return web.json_response({
            "error": "demo_only_plan",
            "detail": "The $5 Sanity check plan unlocks Demo accounts only. Upgrade to Operator ($20) or Institution ($100) for Real trading.",
        }, status=403)
    await store.set_active(target, active)
    asyncio.create_task(push_engine(session, target, active=active, reload=True))
    return web.json_response({"running": active, "loginid": target, "member": _scrub_member(await store.member(target)), "tier": sub["tier"]})


async def trade_switch_handler(request):
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    if not uid:
        return web.json_response({"error": "not_entitled"}, status=403)
    sub = await compute_subscription(store, uid)
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    req_mode = _clean_text(body.get("account_type") or body.get("mode") or "", 8).lower()
    target = _clean_text(body.get("loginid"), 48)
    links = await store.links(uid)
    prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None) or loginid
    # Allow direct Demo <-> Real mode switching on primary managed MT5 account
    if req_mode in ("demo", "real") and not target:
        target = prim
        if not target or not LOGINID_RE.fullmatch(target):
            return web.json_response({"error": "no_linked_account"}, status=400)
        if req_mode == "real" and sub.get("demo_only"):
            return web.json_response({
                "error": "demo_only_plan",
                "detail": "The $5 Sanity check plan unlocks Demo accounts only. Upgrade to switch to Real trading.",
            }, status=403)
        patch = {"account_type": req_mode, "mt5_account_type": req_mode, "is_active": False}
        if req_mode == "demo":
            patch["mt5_server"] = "Deriv-Demo"
        elif req_mode == "real":
            cur_mem = await store.member(target) or {}
            if str(cur_mem.get("mt5_server") or "").lower() == "deriv-demo":
                patch["mt5_server"] = "Deriv-Server"
        try:
            await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", patch)
        except Exception:
            await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", {"account_type": req_mode, "is_active": False})
        asyncio.create_task(push_engine(session, target, active=False, reload=True))
        _bal_cache.clear()
        return web.json_response({"ok": True, "primary": target, "account_type": req_mode, "running": False})
    # Otherwise switch between linked Deriv/MT5 accounts
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "invalid_loginid"}, status=400)
    owned = await store.one(f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&deriv_loginid=eq.{urlq(target, safe='')}&select=deriv_loginid&limit=1")
    if not owned:
        return web.json_response({"error": "not_linked"}, status=403)
    target_mem = await store.member(target) or {}
    t_type = norm_acct_type(target_mem.get("mt5_account_type") or target_mem.get("account_type") or "demo", target)
    if t_type == "real" and sub.get("demo_only"):
        return web.json_response({
            "error": "demo_only_plan",
            "detail": "The $5 Sanity check plan unlocks Demo accounts only. Upgrade to switch to Real trading.",
        }, status=403)
    await store.set_primary(uid, target)
    for l in links:
        await store.set_active(l["deriv_loginid"], False)
        asyncio.create_task(push_engine(session, l["deriv_loginid"], active=False, reload=True))
    _bal_cache.clear()
    return web.json_response({"ok": True, "primary": target, "account_type": t_type, "running": False})


async def trade_risk_handler(request):
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    rp_raw = _finite_float(body.get("risk_pct", 0.5), 0.1, 10.0)
    rd_raw = _finite_float(body.get("daily_loss_limit", 10.0), 1.0, 50.0)
    rm_raw = _finite_float(body.get("max_positions", 2), 1.0, 12.0)
    if rp_raw is None or rd_raw is None or rm_raw is None:
        return web.json_response({"error": "invalid_risk_parameters"}, status=400)
    rp, rm, rd = round(rp_raw, 2), int(round(rm_raw)), round(rd_raw, 2)
    tier_mode = "custom" if _clean_text(body.get("tier_mode") or "dynamic", 16).lower() == "custom" else "dynamic"
    cmr_val = None
    if body.get("custom_max_risk_usd") not in (None, ""):
        cmr_raw = _finite_float(body.get("custom_max_risk_usd"), 1.0, 10000.0)
        if cmr_raw is None:
            return web.json_response({"error": "invalid_max_risk_usd"}, status=400)
        cmr_val = round(cmr_raw, 2)
    sel_syms = _normalize_selected_symbols(body.get("selected_symbols")) if "selected_symbols" in body else None
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    patch = {"risk_pct": rp, "max_positions": rm, "daily_loss_limit": rd, "tier_mode": tier_mode}
    if "custom_max_risk_usd" in body:
        patch["custom_max_risk_usd"] = cmr_val
    if sel_syms is not None:
        patch["selected_symbols"] = sel_syms if sel_syms else None
    try:
        await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", patch)
    except Exception:
        await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", {"risk_pct": rp, "max_positions": rm, "daily_loss_limit": rd})
    asyncio.create_task(push_engine(session, target, reload=True))
    return web.json_response({
        "ok": True,
        "risk_pct": rp,
        "max_positions": rm,
        "daily_loss_limit": rd,
        "tier_mode": tier_mode,
        "custom_max_risk_usd": cmr_val,
        "selected_symbols": sel_syms if sel_syms is not None else [],
    })


async def trade_symbols_handler(request):
    """Saves optional symbol focus list for the user's primary account (empty = scan all 12 markets)."""
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    body = await _safe_json(request)
    if body is None:
        return web.json_response({"error": "bad_request"}, status=400)
    sel_syms = _normalize_selected_symbols(body.get("selected_symbols"))
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    try:
        await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", {"selected_symbols": sel_syms if sel_syms else None})
    except Exception as exc:
        if _is_missing_column_err(exc):
            return web.json_response({"error": "migration_required", "detail": "Run supabase_mt5_managed_migration.sql in Supabase SQL Editor to enable symbol focus."}, status=503)
        raise
    asyncio.create_task(push_engine(session, target, reload=True))
    return web.json_response({"ok": True, "loginid": target, "selected_symbols": sel_syms, "mode": "focused" if sel_syms else "all_markets"})


async def trade_open_handler(request):
    """Manual CFD order entry — lets user open a position even when auto-bot is paused."""
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False, "demo_only": tier == "test"}
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled", "detail": "Active seat required to place CFD trades."}, status=403)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    symbol = _clean_text(body.get("symbol"), 24)
    direction = _clean_text(body.get("direction"), 8).upper()
    if direction in ("BUY", "LONG"):
        direction = "BUY"
    elif direction in ("SELL", "SHORT"):
        direction = "SELL"
    if symbol not in ALLOWED_SYMBOLS_SET or direction not in ("BUY", "SELL"):
        return web.json_response({"error": "invalid_order_params", "detail": "Choose a valid symbol and BUY/SELL direction."}, status=400)
    spec = MT5_MIN_LOT_SPECS[symbol]
    lots_raw = _finite_float(body.get("lots", spec["min_lot"]), spec["min_lot"], spec["max_lot"])
    if lots_raw is None:
        return web.json_response({"error": "invalid_lots", "detail": f"Lots must be between {spec['min_lot']} and {spec['max_lot']} for {symbol}."}, status=400)
    step = spec["lot_step"]
    lots = round(max(spec["min_lot"], min(spec["max_lot"], round(lots_raw / step) * step)), 4)
    entry_px = _finite_float(body.get("entry_price", 0), 0.0, 1e9) or 0.0
    sl_px = _finite_float(body.get("sl_price"), 0.0, 1e9) if body.get("sl_price") not in (None, "", 0) else 0.0
    tp_px = _finite_float(body.get("tp_price"), 0.0, 1e9) if body.get("tp_price") not in (None, "", 0) else 0.0

    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    mem = await store.member(target) or {}
    acct_type = norm_acct_type(mem.get("mt5_account_type") or mem.get("account_type") or "demo", target)
    if sub.get("demo_only") and acct_type == "real":
        return web.json_response({"error": "demo_only_plan", "detail": "The $5 Sanity check plan allows Demo trading only."}, status=403)
    bal = float(mem.get("cfd_balance") if mem.get("cfd_balance") is not None else (mem.get("balance") or 0))
    if symbol in LOCKED_BELOW_100 and bal < 100.0:
        return web.json_response({"error": "symbol_balance_locked", "detail": f"{symbol} requires at least $100 CFD equity."}, status=400)
    existing_sym = await store.rows(
        f"member_trades?member_id=eq.{urlq(target, safe='')}&symbol=eq.{urlq(symbol, safe='')}&status=in.(open,pending_open,closing)&select=id&limit=1"
    )
    if existing_sym:
        return web.json_response({"error": "symbol_already_open", "detail": f"You already have an open position on {symbol}. Close it first."}, status=409)

    usd_per_pt = round(lots * spec["contract_size"], 4)
    est_risk_usd = round(abs(entry_px - sl_px) * usd_per_pt, 2) if (entry_px > 0 and sl_px > 0) else round(usd_per_pt * 1.0, 2)
    tier_info = tier_info_for_balance(bal)
    has_managed = bool(mem.get("mt5_password_enc") and mem.get("mt5_login") and mem.get("mt5_server"))
    exec_mode = "manual_mt5" if has_managed else "paper_cfd"
    status = "pending_open" if has_managed else "open"
    ep = int(time.time())
    ticket = f"MAN-{symbol}-{ep}" if has_managed else f"PAPER-MAN-{symbol}-{ep}"
    trade_row = {
        "member_id": target,
        "symbol": symbol,
        "direction": direction,
        "stake": est_risk_usd,
        "lots": lots,
        "contract_size": spec["contract_size"],
        "usd_per_pt": usd_per_pt,
        "execution_mode": exec_mode,
        "grade": "MANUAL",
        "tier_label": tier_info["label"],
        "entry_price": entry_px,
        "sl_price": sl_px or None,
        "tp_price": tp_px or None,
        "contract_id": ticket,
        "status": status,
        "account_type": acct_type,
        "floating_pnl": 0.0,
    }
    try:
        inserted = await store.insert("member_trades", trade_row)
    except Exception:
        base_keys = {"member_id", "symbol", "direction", "stake", "entry_price", "sl_price", "tp_price", "contract_id", "status", "account_type"}
        inserted = await store.insert("member_trades", {k: v for k, v in trade_row.items() if k in base_keys})
    return web.json_response({"ok": True, "trade": inserted, "execution_mode": exec_mode, "status": status})


async def trade_close_handler(request):
    """User can close any of their own open/pending CFD positions at any time."""
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    trade_id = _clean_text(body.get("trade_id"), 64)
    if not TRADE_ID_RE.fullmatch(trade_id):
        return web.json_response({"error": "invalid_trade_id"}, status=400)
    trade = await store.trade_by_id(trade_id)
    if not trade or trade.get("status") not in ("open", "pending_open", "closing"):
        return web.json_response({"error": "trade_not_open"}, status=404)
    links = await store.links(uid) if uid else []
    my_ids = {l["deriv_loginid"] for l in links}
    if loginid:
        my_ids.add(loginid)
    if trade.get("member_id") not in my_ids:
        return web.json_response({"error": "unauthorized"}, status=403)

    # First try sp_engine_bot.py if configured
    if CONTROL_SECRET:
        st, res, _ = await _engine_request(
            session, "POST", "/internal/close",
            json_body={"trade_id": trade["id"], "loginid": trade["member_id"]},
            headers={"X-SP-CONTROL": CONTROL_SECRET},
            timeout_sec=14.0,
        )
        if st < 500:
            return web.json_response(res, status=st)

    # Direct Supabase fallback so user can always close pending/MT5 trades even if engine restarts
    t_status = str(trade.get("status") or "")
    exec_mode = str(trade.get("execution_mode") or "")
    ticket = str(trade.get("mt5_ticket") or trade.get("contract_id") or "")
    if t_status == "pending_open":
        await store.update("member_trades", f"id=eq.{urlq(str(trade['id']), safe='')}", {
            "status": "closed",
            "exit_price": float(trade.get("entry_price") or 0),
            "pnl": 0.0,
            "floating_pnl": 0.0,
            "exit_reason": "CANCELLED",
            "closed_at": iso(now()),
        })
        return web.json_response({"ok": True, "trade_id": trade_id, "status": "closed", "pnl": 0.0})
    if exec_mode in ("managed_mt5", "manual_mt5", "cfd_ea_bridge") or ticket.isdigit():
        await store.update("member_trades", f"id=eq.{urlq(str(trade['id']), safe='')}", {
            "status": "closing",
            "close_requested_at": iso(now()),
        })
        return web.json_response({"ok": True, "trade_id": trade_id, "status": "closing", "queued_for_mt5": True})
    return web.json_response({"error": "engine_unreachable", "detail": "Trade engine is restarting; retry close in a few seconds."}, status=502)


# ── MT5 CFD BRIDGE ENDPOINTS ──────────────────────────────────────────
async def mt5_bridge_key_handler(request):
    """Authenticated user generates/rotates a personal MT5 EA bridge key (stored hashed as SHA-256)."""
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, tier = await identity_for(store, row)
    sub = await compute_subscription(store, uid) if uid else {"tier": tier, "expired": False}
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    body = await _safe_json(request) or {}
    mt5_login = _clean_text(body.get("mt5_login"), 32)
    if mt5_login and not MT5_LOGIN_RE.fullmatch(mt5_login):
        return web.json_response({"error": "invalid_mt5_login"}, status=400)
    plain_key = "sp_mt5_" + secrets.token_urlsafe(32)
    await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", {
        "mt5_bridge_hash": sha(plain_key),
        **({"mt5_login": mt5_login} if mt5_login else {}),
    })
    asyncio.create_task(push_engine(session, target, reload=True))
    return web.json_response({
        "ok": True,
        "loginid": target,
        "bridge_key": plain_key,  # shown ONCE; only SHA-256 hash is stored
        "poll_url": f"{PUBLIC_AUTH_URL}/api/mt5/poll",
        "report_url": f"{PUBLIC_AUTH_URL}/api/mt5/report",
    })


async def _auth_mt5_member(store: Store, request):
    key = (request.headers.get("X-SP-BRIDGE-KEY") or "").strip()
    if not key.startswith("sp_mt5_") or len(key) < 20:
        return None
    return await store.member_by_bridge_hash(sha(key))


async def mt5_poll_handler(request):
    """MT5 EA polls for pending CFD opens and user-requested closes."""
    store = Store(request.app["http"])
    m = await _auth_mt5_member(store, request)
    if not m:
        return web.json_response({"error": "invalid_bridge_key"}, status=401)
    lid = m["user_id"]
    rows = await store.rows(
        f"member_trades?member_id=eq.{urlq(lid, safe='')}&status=in.(pending_open,closing)&order=opened_at.asc&limit=20&select=id,symbol,direction,lots,entry_price,sl_price,tp_price,contract_id,status,grade,tier_label"
    )
    return web.json_response({
        "ok": True,
        "member_id": lid,
        "is_active": bool(m.get("is_active")),
        "orders": rows,
        "server_time": iso(now()),
    })


async def _apply_mt5_report(session, store: Store, m: dict, body: dict):
    lid = m["user_id"]
    if body.get("balance") is not None:
        bal = _finite_float(body.get("balance"), 0.0, 100_000_000.0)
        if bal is None:
            return 400, {"error": "invalid_balance"}
        patch = {"balance": round(bal, 2), "cfd_balance": round(bal, 2)}
        if body.get("mt5_login"):
            ml = _clean_text(body["mt5_login"], 32)
            if MT5_LOGIN_RE.fullmatch(ml):
                patch["mt5_login"] = ml
        await store.update("sp_members", f"user_id=eq.{urlq(lid, safe='')}", patch)
        _bal_cache.clear()
        asyncio.create_task(push_engine(session, lid, reload=True))

    event = _clean_text(body.get("event") or "heartbeat", 16).lower()
    if event not in ALLOWED_MT5_EVENTS:
        return 400, {"error": "invalid_event"}
    trade_id_raw = body.get("trade_id")
    if event != "heartbeat" and trade_id_raw is not None:
        trade_id = _clean_text(trade_id_raw, 64)
        if not TRADE_ID_RE.fullmatch(trade_id):
            return 400, {"error": "invalid_trade_id"}
        t = await store.trade_by_id(trade_id)
        if not t or t.get("member_id") != lid:
            return 404, {"error": "trade_not_found"}
        if event == "opened":
            ticket = _clean_text(body.get("ticket"), 32)
            if not TICKET_RE.fullmatch(ticket):
                return 400, {"error": "invalid_ticket"}
            entry_px = _finite_float(body.get("entry_price", t.get("entry_price") or 0), 0.0, 1e9)
            lots_v = _finite_float(body.get("lots", t.get("lots") or 0), 0.0, 10000.0)
            if entry_px is None or lots_v is None:
                return 400, {"error": "invalid_fill_numbers"}
            await store.update("member_trades", f"id=eq.{urlq(trade_id, safe='')}", {
                "status": "open",
                "contract_id": ticket,
                "mt5_ticket": ticket,
                "entry_price": entry_px,
                "lots": lots_v,
            })
        elif event == "floating":
            fpnl = _finite_float(body.get("floating_pnl", 0), -1e7, 1e7)
            if fpnl is None:
                return 400, {"error": "invalid_pnl"}
            await store.update("member_trades", f"id=eq.{urlq(trade_id, safe='')}", {
                "floating_pnl": round(fpnl, 2),
            })
        elif event == "closed":
            pnl_v = _finite_float(body.get("pnl", 0), -1e7, 1e7)
            exit_px = _finite_float(body.get("exit_price", 0), 0.0, 1e9)
            if pnl_v is None or exit_px is None:
                return 400, {"error": "invalid_close_numbers"}
            pnl = round(pnl_v, 4)
            await store.update("member_trades", f"id=eq.{urlq(trade_id, safe='')}", {
                "status": "closed",
                "exit_price": exit_px,
                "pnl": pnl,
                "floating_pnl": 0.0,
                "exit_reason": _clean_text(body.get("reason") or "CLOSED", 24).upper(),
                "closed_at": iso(now()),
            })
            await store.rpc("sp_bump_daily_pnl", {"p_user": lid, "p_delta": pnl})
        elif event == "failed":
            await store.update("member_trades", f"id=eq.{urlq(trade_id, safe='')}", {
                "status": "failed",
                "error": _clean_text(body.get("error") or "mt5_rejected", 240),
            })
    return 200, {"ok": True}


async def mt5_report_handler(request):
    """Manual MT5 EA reports live balance, executed ticket fills, floating PnL, and closed deals."""
    session, store = request.app["http"], Store(request.app["http"])
    m = await _auth_mt5_member(store, request)
    if not m:
        return web.json_response({"error": "invalid_bridge_key"}, status=401)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    st, payload = await _apply_mt5_report(session, store, m, body)
    return web.json_response(payload, status=st)


# ── OPTION 1: MANAGED MT5 CREDENTIALS & WINDOWS VPS WORKER ────────────
async def _resolve_or_create_member_for_mt5(store: Store, uid: str, mt5_login: str, acct_type: str):
    links = await store.links(uid)
    prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None)
    if prim:
        return prim
    if links:
        return links[0]["deriv_loginid"]
    # Allow paid users to connect MT5 directly even before Deriv OAuth linking
    target = f"MT5_{mt5_login}"
    existing = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(target, safe='')}&select=user_id&limit=1")
    if existing and existing.get("user_id") != uid:
        return None
    if not existing:
        await store._req("POST", "sp_deriv_links", {"user_id": uid, "deriv_loginid": target, "is_primary": True}, prefer="resolution=ignore-duplicates")
    mem = await store.member(target)
    if not mem:
        await store.upsert_member({
            "user_id": target,
            "sp_user_id": uid,
            "deriv_token": "",
            "account_type": acct_type,
            "balance": 0.0,
            "cfd_balance": 0.0,
            "currency": "USD",
            "is_active": False,
            "risk_pct": 1.0,
            "max_positions": 2,
            "daily_loss_limit": 10.0,
        })
    return target


async def mt5_credentials_get_handler(request):
    """Returns scrubbed managed MT5 connection status for the signed-in user (never returns password)."""
    session, store = request.app["http"], Store(request.app["http"])
    user, auth_status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=auth_status)
    uid = user["id"]
    links, sub = await asyncio.gather(
        store.links(uid),
        compute_subscription(store, uid, user=user),
    )
    prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None) or (links[0]["deriv_loginid"] if links else None)
    member = None
    if prim:
        try:
            member = await store.member(prim)
        except Exception as exc:
            if _is_missing_column_err(exc):
                return web.json_response({"error": "migration_required", "detail": "Run supabase_mt5_managed_migration.sql in Supabase SQL Editor."}, status=503)
            raise
    summary = _mt5_managed_summary(member)
    ws = _worker_status_summary()
    return web.json_response({
        "ok": True,
        "entitled": bool(entitled(sub["tier"]) and not sub.get("expired")),
        "tier": sub["tier"],
        "unlimited": bool(sub.get("unlimited")),
        "demo_only": bool(sub.get("demo_only")),
        "servers": list(DEFAULT_MT5_SERVERS),
        "worker_status": ws,
        "mt5": summary,
        **summary,
    })


async def mt5_credentials_post_handler(request):
    """Seat-gated endpoint: stores encrypted MT5 login credentials for Option 1 Windows VPS workers."""
    session, store = request.app["http"], Store(request.app["http"])
    user, auth_status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=auth_status)
    uid = user["id"]
    sub = await compute_subscription(store, uid, user=user)
    if sub.get("expired") or not entitled(sub["tier"]):
        return web.json_response({"error": "seat_required", "detail": "An active paid seat is required to connect managed MT5 auto-trading."}, status=403)
    if not fernet:
        return web.json_response({"error": "vault_not_configured", "detail": "Server encryption key (VAULT_KEY) is not configured yet. Ask the admin to set VAULT_KEY."}, status=503)

    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    mt5_login = _clean_text(body.get("mt5_login"), 24)
    mt5_server = _clean_text(body.get("mt5_server"), 64)
    mt5_password = str(body.get("mt5_password") or "")
    mt5_password = CTRL_CHARS_RE.sub("", mt5_password)
    raw_type = body.get("mt5_account_type") or body.get("account_type") or "demo"
    acct_type = "real" if _clean_text(raw_type, 8).lower() == "real" else "demo"
    if sub.get("demo_only") and acct_type == "real":
        return web.json_response({
            "error": "demo_only_plan",
            "detail": "The $5 Sanity check plan unlocks Demo accounts only. Upgrade to Operator ($20) or Institution ($100) to connect a Real MT5 account.",
        }, status=403)

    if not MT5_LOGIN_RE.fullmatch(mt5_login):
        return web.json_response({"error": "invalid_mt5_login", "detail": "Enter your numeric MT5 login ID (digits only)."}, status=400)
    if not MT5_SERVER_RE.fullmatch(mt5_server):
        return web.json_response({"error": "invalid_mt5_server", "detail": "Select a valid Deriv MT5 server name."}, status=400)
    if mt5_password and (len(mt5_password) < 4 or len(mt5_password) > 128):
        return web.json_response({"error": "invalid_mt5_password", "detail": "MT5 password must be between 4 and 128 characters."}, status=400)

    target = await _resolve_or_create_member_for_mt5(store, uid, mt5_login, acct_type)
    if not target:
        return web.json_response({"error": "mt5_login_in_use", "detail": "This MT5 login is already linked to another SyntheticPulse account."}, status=409)
    await store.set_primary(uid, target)

    existing = await store.member(target) or {}
    has_existing_pw = bool(existing.get("mt5_password_enc"))
    if not mt5_password and not has_existing_pw:
        return web.json_response({"error": "password_required", "detail": "Enter your MT5 trading password to connect."}, status=400)

    patch = {
        "sp_user_id": uid,
        "account_type": acct_type,
        "mt5_login": mt5_login,
        "mt5_server": mt5_server,
        "mt5_account_type": acct_type,
        "mt5_execution_mode": "managed_mt5",
        "mt5_status": "pending",
        "mt5_last_error": "",
    }
    if "selected_symbols" in body:
        sel_syms = _normalize_selected_symbols(body.get("selected_symbols"))
        patch["selected_symbols"] = sel_syms if sel_syms else None
    if mt5_password:
        patch["mt5_password_enc"] = fernet.encrypt(mt5_password.encode()).decode()

    try:
        await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", patch)
    except Exception as exc:
        if "selected_symbols" in patch and _is_missing_column_err(exc):
            patch.pop("selected_symbols", None)
            try:
                await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", patch)
            except Exception as exc2:
                if _is_missing_column_err(exc2):
                    return web.json_response({"error": "migration_required", "detail": "Run supabase_mt5_managed_migration.sql in Supabase SQL Editor first."}, status=503)
                raise
        elif _is_missing_column_err(exc):
            return web.json_response({"error": "migration_required", "detail": "Run supabase_mt5_managed_migration.sql in Supabase SQL Editor first."}, status=503)
        else:
            raise

    _bal_cache.clear()
    cache_drop(uid=uid)
    asyncio.create_task(push_engine(session, target, reload=True))
    updated = await store.member(target)
    summary = _mt5_managed_summary(updated)
    return web.json_response({"ok": True, "loginid": target, "worker_status": _worker_status_summary(), "mt5": summary, **summary})


async def mt5_credentials_delete_handler(request):
    """Wipes stored encrypted MT5 password, pauses seat, and marks managed MT5 disconnected."""
    session, store = request.app["http"], Store(request.app["http"])
    user, auth_status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=auth_status)
    uid = user["id"]
    links = await store.links(uid)
    for l in links:
        lid = l["deriv_loginid"]
        try:
            await store.update("sp_members", f"user_id=eq.{urlq(lid, safe='')}", {
                "mt5_password_enc": None,
                "mt5_status": "disconnected",
                "mt5_last_error": "",
                "is_active": False,
            })
        except Exception as exc:
            if _is_missing_column_err(exc):
                return web.json_response({"error": "migration_required", "detail": "Run supabase_mt5_managed_migration.sql in Supabase SQL Editor first."}, status=503)
            raise
        asyncio.create_task(push_engine(session, lid, active=False, reload=True))
    _bal_cache.clear()
    cache_drop(uid=uid)
    summary = _mt5_managed_summary(None)
    return web.json_response({"ok": True, "worker_status": _worker_status_summary(), "mt5": summary, **summary})


async def mt5_worker_roster_handler(request):
    """Internal Windows VPS worker endpoint (X-SP-CONTROL required). Returns decrypted credentials in-memory over HTTPS."""
    if not _control_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    if not fernet:
        return web.json_response({"error": "vault_not_configured"}, status=503)
    _worker_state["last_roster_poll_ts"] = time.time()
    _worker_state["last_roster_poll_at"] = iso(now())
    store = Store(request.app["http"])
    try:
        rows = await store.rows(
            "sp_members?mt5_password_enc=not.is.null&select=user_id,sp_user_id,mt5_login,mt5_server,mt5_account_type,mt5_password_enc,mt5_status,is_active,risk_pct,max_positions,daily_loss_limit,currency,selected_symbols&limit=250"
        )
    except Exception:
        try:
            rows = await store.rows(
                "sp_members?mt5_password_enc=not.is.null&select=user_id,sp_user_id,mt5_login,mt5_server,mt5_account_type,mt5_password_enc,mt5_status,is_active,risk_pct,max_positions,daily_loss_limit,currency&limit=250"
            )
        except Exception as exc:
            if _is_missing_column_err(exc):
                return web.json_response({"error": "migration_required"}, status=503)
            raise

    members = []
    for r in rows:
        uid = r.get("sp_user_id") or ""
        demo_only = False
        if uid:
            sub = await compute_subscription(store, uid)
            if sub.get("expired") or not entitled(sub["tier"]):
                continue
            demo_only = bool(sub.get("demo_only"))
        acct_t = norm_acct_type(r.get("mt5_account_type") or "demo", r["user_id"])
        # Hard server-side gate: $5 Sanity check plan CANNOT run on a Real MT5 account
        if demo_only and acct_t == "real":
            continue
        pw_enc = r.get("mt5_password_enc") or ""
        mlogin = str(r.get("mt5_login") or "")
        mserver = str(r.get("mt5_server") or "")
        if not (pw_enc and mlogin and mserver):
            continue
        try:
            plain_pw = fernet.decrypt(pw_enc.encode()).decode()
        except Exception:
            await store.update("sp_members", f"user_id=eq.{urlq(r['user_id'], safe='')}", {
                "mt5_status": "error",
                "mt5_last_error": "Stored password could not be decrypted. Re-enter MT5 credentials.",
            })
            continue
        members.append({
            "member_id": r["user_id"],
            "mt5_login": mlogin,
            "mt5_server": mserver,
            "mt5_account_type": acct_t,
            "demo_only": demo_only,
            "mt5_password": plain_pw,
            "is_active": bool(r.get("is_active")),
            "risk_pct": float(r.get("risk_pct") or 1.0),
            "max_positions": int(r.get("max_positions") or 2),
            "daily_loss_limit": float(r.get("daily_loss_limit") or 10.0),
            "currency": str(r.get("currency") or "USD"),
            "selected_symbols": _normalize_selected_symbols(r.get("selected_symbols")),
        })
    _worker_state["roster_count"] = len(members)
    return web.json_response({"ok": True, "count": len(members), "members": members, "server_time": iso(now())})


async def mt5_worker_heartbeat_handler(request):
    """Internal Windows VPS worker endpoint (X-SP-CONTROL required). Updates login status, equity, and errors."""
    if not _control_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    _worker_state["last_heartbeat_ts"] = time.time()
    _worker_state["last_heartbeat_at"] = iso(now())
    session, store = request.app["http"], Store(request.app["http"])
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    member_id = _clean_text(body.get("member_id"), 48)
    if not LOGINID_RE.fullmatch(member_id):
        return web.json_response({"error": "invalid_member_id"}, status=400)
    status = _clean_text(body.get("status") or "connected", 24).lower()
    if status not in ALLOWED_MT5_STATUSES:
        return web.json_response({"error": "invalid_status"}, status=400)
    patch = {
        "mt5_status": status,
        "mt5_last_error": _clean_text(body.get("last_error") or "", 240),
        "mt5_last_heartbeat": iso(now()),
    }
    if body.get("balance") is not None:
        bal = _finite_float(body.get("balance"), 0.0, 100_000_000.0)
        if bal is not None:
            patch["balance"] = round(bal, 2)
            patch["cfd_balance"] = round(bal, 2)
    if body.get("mt5_login"):
        ml = _clean_text(body.get("mt5_login"), 24)
        if MT5_LOGIN_RE.fullmatch(ml):
            patch["mt5_login"] = ml
    if body.get("mt5_server"):
        ms = _clean_text(body.get("mt5_server"), 64)
        if MT5_SERVER_RE.fullmatch(ms):
            patch["mt5_server"] = ms
    if status in ("auth_failed", "two_factor_required"):
        patch["is_active"] = False
    await store.update("sp_members", f"user_id=eq.{urlq(member_id, safe='')}", patch)
    _bal_cache.clear()
    asyncio.create_task(push_engine(session, member_id, reload=True))
    return web.json_response({"ok": True})


async def mt5_worker_orders_handler(request):
    """Internal Windows VPS worker endpoint (X-SP-CONTROL required). Lists pending opens & closes."""
    if not _control_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    member_id = _clean_text(request.query.get("member_id"), 48)
    if not LOGINID_RE.fullmatch(member_id):
        return web.json_response({"error": "invalid_member_id"}, status=400)
    store = Store(request.app["http"])
    m = await store.member(member_id)
    if not m:
        return web.json_response({"error": "member_not_found"}, status=404)
    try:
        rows = await store.rows(
            f"member_trades?member_id=eq.{urlq(member_id, safe='')}&status=in.(pending_open,closing,open)&order=opened_at.asc&limit=40&select=id,symbol,direction,lots,entry_price,sl_price,tp_price,contract_id,mt5_ticket,status,grade,tier_label,execution_mode"
        )
    except Exception:
        rows = await store.rows(
            f"member_trades?member_id=eq.{urlq(member_id, safe='')}&status=in.(pending_open,closing,open)&order=opened_at.asc&limit=40&select=id,symbol,direction,lots,entry_price,sl_price,tp_price,contract_id,status,grade,tier_label"
        )
    return web.json_response({
        "ok": True,
        "member_id": member_id,
        "is_active": bool(m.get("is_active")),
        "orders": rows,
        "server_time": iso(now()),
    })


async def mt5_worker_report_handler(request):
    """Internal Windows VPS worker endpoint (X-SP-CONTROL required). Reports fills, floating PnL, and closes."""
    if not _control_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    session, store = request.app["http"], Store(request.app["http"])
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    member_id = _clean_text(body.get("member_id"), 48)
    if not LOGINID_RE.fullmatch(member_id):
        return web.json_response({"error": "invalid_member_id"}, status=400)
    m = await store.member(member_id)
    if not m:
        return web.json_response({"error": "member_not_found"}, status=404)
    st, payload = await _apply_mt5_report(session, store, m, body)
    return web.json_response(payload, status=st)


# ── HISTORY / ORDERS / ADMIN / LOGOUT ─────────────────────────────────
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
        loginid = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None) or loginid
    paged = request.query.get("paged", "") in ("1", "true", "yes")
    if not loginid:
        return web.json_response({"trades": [], "has_more": False, "offset": 0, "limit": 0, "loginid": ""} if paged else [])
    try:
        limit = min(500, max(1, int(request.query.get("limit", "500"))))
        offset = max(0, min(100000, int(request.query.get("offset", "0"))))
    except ValueError:
        return web.json_response({"error": "invalid_pagination"}, status=400)
    rows = await store.trades_paged(loginid, since_iso=_since_iso_for_range(request.query.get("range", "all")), limit=limit + 1, offset=offset)
    has_more = len(rows) > limit
    rows = rows[:limit]
    return web.json_response({"trades": rows, "has_more": has_more, "offset": offset, "limit": limit, "loginid": loginid} if paged else rows)


async def create_order_handler(request):
    session, store = request.app["http"], Store(request.app["http"])
    user, auth_status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=auth_status)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    plan = _clean_text(body.get("plan"), 24).lower()
    method = _clean_text(body.get("method") or "crypto", 16).lower()
    contact = _clean_text(body.get("contact"), 120)
    txid = _clean_text(body.get("txid"), 96)
    if plan not in PLAN_PRICES or method not in ("crypto", "airtel") or not contact or not txid:
        return web.json_response({"error": "invalid_order_fields"}, status=400)
    if not (EMAIL_RE.fullmatch(contact) or TG_RE.fullmatch(contact)):
        return web.json_response({"error": "invalid_contact"}, status=400)
    if method == "airtel":
        if not AIRTEL_TXID_RE.fullmatch(txid):
            return web.json_response({"error": "invalid_txid"}, status=400)
    else:
        if not CRYPTO_TXID_RE.fullmatch(txid):
            return web.json_response({"error": "invalid_txid"}, status=400)
        txid = txid.lower()
    uid = user["id"]
    if await store.one(f"sp_orders?txid=eq.{urlq(txid, safe='')}&status=in.(pending,approved)&select=id&limit=1"):
        return web.json_response({"error": "duplicate_txid"}, status=409)
    price = PLAN_PRICES[plan]
    code = f"SP-{secrets.token_hex(3).upper()}"
    network = f"AIRTEL:{AIRTEL_MERCHANT_CODE}" if method == "airtel" else "TRC20"
    await store.insert("sp_orders", {"user_id": uid, "code": code, "plan": plan, "price": price, "amount_usdt": price if method == "crypto" else 0, "method": method, "network": network, "txid": txid, "contact": contact, "status": "pending"})
    asyncio.create_task(send_tg_alert(session, f"New {method.upper()} Order {code} ({plan} ${price}) TXID: {txid}"))
    return web.json_response({"ok": True, "code": code, "plan": plan, "price": price, "method": method, "network": network, "status": "pending"})


async def list_orders_handler(request):
    session, store = request.app["http"], Store(request.app["http"])
    user, status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "unauthorized"}, status=status)
    return web.json_response(await store.user_orders(user["id"]))


async def _audit_admin(store: Store, actor: dict, action: str, target: str, meta: dict = None):
    try:
        await store.insert("sp_admin_audit", {
            "actor_uid": str((actor or {}).get("id") or ""),
            "actor_email": _clean_text((actor or {}).get("email") or "", 120),
            "action": _clean_text(action, 48),
            "target": _clean_text(target, 96),
            "meta": meta or {},
        })
    except Exception:
        # Audit table may not exist until migration is run; never block action, but log to stdout.
        log("AUDIT", action, actor=str((actor or {}).get("email") or ""), target=target, meta=meta or {})


async def _require_admin(request):
    session, store = request.app["http"], Store(request.app["http"])
    jwt = request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return None, None, web.json_response({"error": "unauthorized"}, status=status)
    prof = await store.safe_profile_select(user["id"]) or {}
    if not is_admin_user(user, prof):
        log("WARN", "unauthorized admin attempt", uid=user.get("id"), email=user.get("email"), ip=_client_ip(request))
        return None, None, web.json_response({"error": "forbidden"}, status=403)
    has_mfa = _user_has_verified_mfa(user)
    if has_mfa and _jwt_aal(jwt) != "aal2":
        return None, None, web.json_response({"error": "mfa_required"}, status=403)
    if ADMIN_REQUIRE_MFA and not has_mfa:
        return None, None, web.json_response({"error": "mfa_enrollment_required"}, status=403)
    return store, user, None


async def admin_overview_handler(request):
    store, _, err = await _require_admin(request)
    if err:
        return err
    async def _get_members():
        try:
            return await store.rows("sp_members?order=user_id.asc&limit=500&select=user_id,sp_user_id,account_type,balance,cfd_balance,currency,is_active,risk_pct,max_positions,daily_loss_limit,daily_pnl,tier_mode,mt5_login,mt5_server,mt5_account_type,mt5_status,mt5_last_error,mt5_last_heartbeat,mt5_password_enc,mt5_bridge_hash,selected_symbols")
        except Exception:
            try:
                return await store.rows("sp_members?order=user_id.asc&limit=500&select=user_id,sp_user_id,account_type,balance,cfd_balance,currency,is_active,risk_pct,max_positions,daily_loss_limit,daily_pnl,tier_mode,mt5_login,mt5_bridge_hash")
            except Exception:
                return await store.rows("sp_members?order=user_id.asc&limit=500&select=user_id,sp_user_id,account_type,balance,currency,is_active,risk_pct,max_positions,daily_loss_limit,daily_pnl")
    orders, raw_members = await asyncio.gather(
        store.rows("sp_orders?order=created_at.desc&limit=200&select=*"),
        _get_members(),
    )
    eng_hdrs = {"X-SP-CONTROL": CONTROL_SECRET} if CONTROL_SECRET else None
    st, eng, _ = await _engine_request(request.app["http"], "GET", "/internal/health", headers=eng_hdrs, timeout_sec=8.0)
    if st in (401, 404):
        st, eng, _ = await _engine_request(request.app["http"], "GET", "/health", timeout_sec=8.0)
    active_cnt = sum(1 for m in raw_members if m.get("is_active"))
    ws = _worker_status_summary()
    return web.json_response({
        "engine": eng if st == 200 else {"running": None},
        "worker_status": ws,
        "kpis": {
            "pending_orders": sum(1 for o in orders if o.get("status") == "pending"),
            "approved_revenue_usdt": round(sum(float(o.get("price") or 0) for o in orders if o.get("status") == "approved"), 2),
            "members_total": len(raw_members),
            "members_active": active_cnt,
            "active_seats": active_cnt,
            "mt5_connected": sum(1 for m in raw_members if str(m.get("mt5_status") or "").lower() == "connected"),
        },
        "orders": orders,
        "members": [_scrub_member(m) for m in raw_members],
    })


async def admin_approve_order_handler(request):
    store, admin_user, err = await _require_admin(request)
    if err:
        return err
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    oid = _clean_text(body.get("order_id"), 64)
    if not ORDER_ID_RE.fullmatch(oid):
        return web.json_response({"error": "invalid_order_id"}, status=400)
    order = await store.one(f"sp_orders?id=eq.{urlq(oid, safe='')}&select=*&limit=1")
    if not order:
        return web.json_response({"error": "order_not_found"}, status=404)
    if str(order.get("status") or "").lower() not in ("pending", "paid"):
        return web.json_response({"error": "order_already_processed"}, status=409)
    uid, plan = str(order.get("user_id") or ""), (order.get("plan") or "test").lower()
    tier = plan if plan in PLAN_PRICES else "test"
    prof = await store.safe_profile_select(uid) or {}
    exp_dt = _calc_stacked_expiry(prof.get("tier_expires_at"), plan)
    exp_iso = iso(exp_dt) if exp_dt else None
    updated = await store._req(
        "PATCH",
        f"sp_orders?id=eq.{urlq(oid, safe='')}&status=in.(pending,paid)",
        {"status": "approved", "approved_at": iso(now())},
        "return=representation",
    )
    if not updated:
        return web.json_response({"error": "order_already_processed"}, status=409)
    if uid:
        await store.safe_update_profile_expiry(uid, tier, exp_iso)
        cache_drop(uid=uid)
    await _audit_admin(store, admin_user, "order_approve", oid, {"tier": tier, "user_id": uid, "expires_at": exp_iso})
    return web.json_response({"ok": True, "tier": tier, "expires_at": exp_iso})


async def admin_reject_order_handler(request):
    store, admin_user, err = await _require_admin(request)
    if err:
        return err
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    oid = _clean_text(body.get("order_id"), 64)
    if not ORDER_ID_RE.fullmatch(oid):
        return web.json_response({"error": "invalid_order_id"}, status=400)
    updated = await store._req(
        "PATCH",
        f"sp_orders?id=eq.{urlq(oid, safe='')}&status=in.(pending,paid)",
        {"status": "rejected"},
        "return=representation",
    )
    if not updated:
        return web.json_response({"error": "order_not_pending"}, status=409)
    await _audit_admin(store, admin_user, "order_reject", oid, {})
    return web.json_response({"ok": True})


async def admin_engine_handler(request):
    store, admin_user, err = await _require_admin(request)
    if err:
        return err
    if not CONTROL_SECRET:
        return web.json_response({"error": "server_misconfigured"}, status=500)
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    action = _clean_text(body.get("action"), 16).lower()
    if action not in ALLOWED_ENGINE_ACTIONS:
        return web.json_response({"error": "unknown_action"}, status=400)
    st, res, _ = await _engine_request(request.app["http"], "POST", "/control", json_body={"action": action}, headers={"X-SP-CONTROL": CONTROL_SECRET}, timeout_sec=15.0)
    await _audit_admin(store, admin_user, "engine_control", action, {"status": st})
    return web.json_response(res, status=st)


async def admin_member_handler(request):
    store, admin_user, err = await _require_admin(request)
    if err:
        return err
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    lid = _clean_text(body.get("loginid"), 48)
    if not LOGINID_RE.fullmatch(lid):
        return web.json_response({"error": "invalid_loginid"}, status=400)
    active = bool(body.get("active"))
    await store.set_active(lid, active)
    asyncio.create_task(push_engine(request.app["http"], lid, active=active, reload=True))
    await _audit_admin(store, admin_user, "member_toggle", lid, {"active": active})
    return web.json_response({"ok": True, "loginid": lid, "active": active})


async def internal_refresh_handler(request):
    if not _control_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    _bal_cache.clear()
    _tier_cache.clear()
    _admin_email_cache.clear()
    return web.json_response({"ok": True})


async def logout_handler(request):
    store = Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    if row.get("token_hash"):
        await store._req("DELETE", f"sp_sessions?token_hash=eq.{row['token_hash']}")
    cache_drop(token_hash=row.get("token_hash") or "", jwt_hash=_request_jwt_hash(request))
    return web.json_response({"ok": True})


async def link_revoke_handler(request):
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if row:
        uid = row.get("sp_user_id")
        if uid:
            for l in await store.links(uid):
                lid = l["deriv_loginid"]
                await store.set_active(lid, False)
                await store.update("sp_members", f"user_id=eq.{urlq(lid, safe='')}", {"deriv_token": "", "mt5_bridge_hash": None})
                await store._req("DELETE", f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&deriv_loginid=eq.{urlq(lid, safe='')}")
                asyncio.create_task(push_engine(session, lid, active=False, reload=True))
        if row.get("token_hash"):
            await store._req("DELETE", f"sp_sessions?token_hash=eq.{row['token_hash']}")
        cache_drop(token_hash=row.get("token_hash") or "", uid=uid, jwt_hash=_request_jwt_hash(request))
    return web.json_response({"ok": True})


async def on_startup(app):
    app["http"] = aiohttp.ClientSession(connector=aiohttp.TCPConnector(limit=120, limit_per_host=40))
    if not CONTROL_SECRET or len(CONTROL_SECRET) < 24:
        log("WARN", "CONTROL_SECRET is missing or shorter than 24 chars — set a strong random secret in production")
    if not fernet:
        log("WARN", "VAULT_KEY is missing — Deriv token encryption is disabled until configured")


async def on_cleanup(app):
    await app["http"].close()


def make_app():
    app = web.Application(middlewares=[cors], client_max_size=MAX_BODY_BYTES, debug=False)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_get("/", health_handler)
    app.router.add_get("/health", health_handler)
    app.router.add_post("/auth/exchange", exchange_handler)
    app.router.add_post("/auth/logout", logout_handler)
    app.router.add_get("/api/accounts", accounts_handler)
    app.router.add_get("/api/profile", profile_handler)
    app.router.add_get("/api/private", private_handler)
    app.router.add_post("/api/trade/control", trade_control_handler)
    app.router.add_post("/api/trade/switch", trade_switch_handler)
    app.router.add_post("/api/trade/risk", trade_risk_handler)
    app.router.add_post("/api/trade/symbols", trade_symbols_handler)
    app.router.add_post("/api/trade/open", trade_open_handler)
    app.router.add_post("/api/trade/close", trade_close_handler)
    app.router.add_get("/api/trade/history", trade_history_handler)
    app.router.add_post("/api/mt5/bridge-key", mt5_bridge_key_handler)
    app.router.add_post("/api/mt5/poll", mt5_poll_handler)
    app.router.add_post("/api/mt5/report", mt5_report_handler)
    app.router.add_get("/api/mt5/credentials", mt5_credentials_get_handler)
    app.router.add_post("/api/mt5/credentials", mt5_credentials_post_handler)
    app.router.add_delete("/api/mt5/credentials", mt5_credentials_delete_handler)
    app.router.add_get("/api/mt5/worker/roster", mt5_worker_roster_handler)
    app.router.add_post("/api/mt5/worker/heartbeat", mt5_worker_heartbeat_handler)
    app.router.add_get("/api/mt5/worker/orders", mt5_worker_orders_handler)
    app.router.add_post("/api/mt5/worker/report", mt5_worker_report_handler)
    app.router.add_post("/api/orders", create_order_handler)
    app.router.add_get("/api/orders", list_orders_handler)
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
    log("BOOT", "sp-auth v6.1 hardened CFD", engine_compat="8.0", port=PORT, env=ENVIRONMENT, admin_mfa_mandatory=ADMIN_REQUIRE_MFA)
    web.run_app(make_app(), host="0.0.0.0", port=PORT, print=None)
