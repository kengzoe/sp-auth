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

from pesapal import REFERENCE, Pesapal, PesapalConfig, PesapalError, add_months, uuid_text, verified_payment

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
INVITE_RETURN_URL = os.environ.get("INVITE_RETURN_URL", "https://syntheticpulse.pro/index.html?setup_password=1").strip()
DEFAULT_BOT_URL   = os.environ.get("DEFAULT_BOT_URL", "https://syntheticpulse.pro/sp-engine").strip().rstrip("/")
_raw_bot_url      = os.environ.get("BOT_URL", "").strip().rstrip("/")
if _raw_bot_url and not _raw_bot_url.startswith(("http://", "https://")):
    _raw_bot_url = "https://" + _raw_bot_url
BOT_URL           = _raw_bot_url or DEFAULT_BOT_URL
BOT_FALLBACK_URL  = os.environ.get("BOT_FALLBACK_URL", DEFAULT_BOT_URL).strip().rstrip("/")
CONTROL_SECRET    = os.environ.get("CONTROL_SECRET", "").strip()
AFFILIATE_TOKEN   = os.environ.get("DERIV_AFFILIATE", "HVVJVPTMA2MA")
PORT              = int(os.environ.get("PORT", "10000"))
BIND_HOST         = os.environ.get("BIND_HOST", "0.0.0.0")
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
FLOATING_PNL_TTL = 20
MAX_JWT_CACHE = 2000
MAX_RL_BUCKETS = 8000
PLAN_PRICES = {"test": 5, "operator": 20, "institution": 100}
PLAN_DAYS   = {"test": 7, "operator": 30, "institution": None}
PESAPAL_IPN_PATH = "/api/billing/pesapal/ipn"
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
MT5_BRIDGE_LOGIN_RE = re.compile(r"^[0-9A-Za-z_-]{3,32}$")
MT5_MANAGED_ENABLED = os.environ.get("MT5_MANAGED_ENABLED", "").strip().lower() == "true"
MT5_WORKER_SECRET = os.environ.get("MT5_WORKER_SECRET", "").strip()
if MT5_MANAGED_ENABLED and (len(MT5_WORKER_SECRET) < 32 or MT5_WORKER_SECRET == CONTROL_SECRET):
    raise SystemExit("Managed MT5 requires a distinct MT5_WORKER_SECRET of at least 32 characters")
TICKET_RE      = re.compile(r"^[0-9]{1,32}$")
ORDER_ID_RE    = re.compile(r"^[A-Za-z0-9-]{1,64}$")
TRADE_ID_RE    = re.compile(r"^[A-Za-z0-9-]{1,64}$")
CTRL_CHARS_RE  = re.compile(r"[\x00-\x1f\x7f]")
ALLOWED_ENGINE_ACTIONS = {"start", "resume", "stop", "halt"}
ALLOWED_TRADE_ACTIONS  = {"stop", "halt", "pause", "start", "resume", "restart"}
ALLOWED_MT5_EVENTS     = {"heartbeat", "opened", "floating", "closed", "failed"}
ALLOWED_MT5_STATUSES   = {"disconnected", "pending", "connecting", "connected", "auth_failed", "two_factor_required", "error"}
MT5_DEMO_SERVER       = "Deriv-Demo"
MT5_DEMO_SERVER_ERROR = "Use the MT5 demo login from Deriv Trader's Hub and the Deriv-Demo server."
MT5_ORDER_SETTINGS = os.environ.get("MT5_ORDER_SETTINGS", "false").lower() == "true"

if not all([SUPABASE_URL, SUPABASE_KEY]):
    raise SystemExit("Missing SUPABASE_URL / SUPABASE_SERVICE_KEY")

try:
    PESAPAL_CONFIG = PesapalConfig.from_env(f"{ALLOWED_ORIGIN.split(',')[0].strip().rstrip('/')}/index.html", PLAN_PRICES)
except ValueError as exc:
    raise SystemExit(str(exc)) from exc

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
    return [BOT_URL, BOT_FALLBACK_URL] if BOT_FALLBACK_URL and BOT_FALLBACK_URL != BOT_URL else [BOT_URL]


async def _engine_request(session: aiohttp.ClientSession, method: str, path: str, json_body=None, headers=None, timeout_sec: float = 12.0):
    last_err = "no_response"
    bases = _bot_urls()
    for base in bases:
        try:
            async with session.request(method, f"{base}{path}", json=json_body, headers=headers, timeout=aiohttp.ClientTimeout(total=timeout_sec)) as r:
                raw = await r.text()
                try:
                    data = json.loads(raw) if raw else {}
                except Exception:
                    data = {"raw": raw[:200]}
                if r.status == 401:
                    return 401, {"error": "control_secret_mismatch"}, base
                if r.status >= 500 or (r.status == 404 and base != bases[-1]):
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
    out["mt5_order_settings"] = MT5_ORDER_SETTINGS and _managed_mt5_account(m)
    out["cfd_balance"] = _cfd_equity(m)
    out["active_tier"] = tier_info_for_balance(out["cfd_balance"] or 0.0)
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


def _cfd_equity(member):
    if not member:
        return None
    if member.get("mt5_execution_mode") == "managed_mt5" and not _managed_mt5_ready(member):
        return None
    equity = _finite_float(member.get("cfd_balance"))
    return round(equity, 2) if equity is not None else None


def _mt5_managed_summary(m: dict = None) -> dict:
    ws = _worker_status_summary()
    if not m:
        return {
            "configured": False,
            "has_password": False,
            "mt5_login": "",
            "mt5_server": MT5_DEMO_SERVER,
            "mt5_account_type": "demo",
            "status": "disconnected",
            "last_error": "",
            "last_heartbeat": None,
            "cfd_balance": None,
            "is_active": False,
            "execution_mode": "managed_mt5",
            "loginid": "",
            "selected_symbols": [],
            "custom_max_risk_usd": None,
            "worker_online": ws["online"],
        }
    has_pw = bool(m.get("mt5_password_enc"))
    mlogin = str(m.get("mt5_login") or "")
    mserver = str(m.get("mt5_server") or MT5_DEMO_SERVER)
    mtype = norm_acct_type(m.get("mt5_account_type") or m.get("account_type") or "demo", m.get("user_id") or "")
    wrong_server = has_pw and not _valid_mt5_server(mtype, mserver)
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
        "status": "error" if wrong_server else str(m.get("mt5_status") or "disconnected"),
        "last_error": MT5_DEMO_SERVER_ERROR if wrong_server else str(m.get("mt5_last_error") or ""),
        "last_heartbeat": m.get("mt5_last_heartbeat"),
        "cfd_balance": _cfd_equity(m),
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

    async def auth_admin(self, method, path, data=None):
        async with self.s.request(method, f"{SUPABASE_URL}/auth/v1/{path}",
                                  json=data, headers=self._h(), timeout=HTTP) as response:
            if response.status == 204:
                return response.status, {}
            result = await response.json(content_type=None)
            total = response.headers.get("X-Total-Count", "")
            if total.isdigit() and isinstance(result, dict):
                result["total"] = int(total)
            return response.status, result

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

    async def pages(self, path, cursor_field, page_size=100):
        query = f"{path}&order={cursor_field}.asc&limit={page_size}"
        rows = await self.rows(query)
        while rows:
            yield rows
            if len(rows) < page_size:
                break
            cursor = urlq(str(rows[-1][cursor_field]), safe="")
            rows = await self.rows(f"{query}&{cursor_field}=gt.{cursor}")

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
            try:
                return await self.one(f"sp_profiles?id=eq.{u_q}&select=id,tier,display_name,tier_expires_at&limit=1")
            except Exception:
                return await self.one(f"sp_profiles?id=eq.{u_q}&select=id,tier,display_name&limit=1")

    async def access_profile(self, uid, legacy_profile=None):
        if not PESAPAL_CONFIG:
            return legacy_profile if legacy_profile is not None else await self.safe_profile_select(uid)
        return await self.one(
            f"sp_pesapal_effective_access?environment=eq.{PESAPAL_CONFIG.environment}"
            f"&id=eq.{urlq(uid, safe='')}&select=tier,tier_expires_at&limit=1"
        )

    async def safe_update_profile_expiry(self, uid, tier, expires_at_iso=None):
        u_q = f"id=eq.{urlq(str(uid), safe='')}"
        try:
            await self.update("sp_profiles", u_q, {"tier": tier, "tier_expires_at": expires_at_iso})
        except Exception:
            await self.update("sp_profiles", u_q, {"tier": tier})

    async def approved_orders(self, uid):
        return await self.rows(f"sp_orders?user_id=eq.{urlq(str(uid), safe='')}&status=eq.approved&order=approved_at.asc,created_at.asc&limit=30&select=*")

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

    async def active_trades(self, loginid):
        query = (f"member_trades?member_id=eq.{urlq(loginid, safe='')}"
                 "&status=in.(pending_open,open,closing)&select=*")
        trades = []
        async for page in self.pages(query, "id"):
            trades.extend(page)
        return trades

    async def trades_paged(self, loginid, since_iso=None, limit=500, offset=0, closed_only=False):
        q = f"member_trades?member_id=eq.{urlq(loginid, safe='')}"
        order = "opened_at.desc,id.desc"
        if closed_only:
            q += "&status=eq.closed&or=(exit_reason.is.null,exit_reason.neq.legacy_quarantine)"
            order = "closed_at.desc.nullslast,id.desc"
        if since_iso:
            s_q = urlq(since_iso, safe="")
            q += f"&closed_at=gte.{s_q}" if closed_only else f"&or=(closed_at.gte.{s_q},opened_at.gte.{s_q})"
        return await self.rows(f"{q}&order={order}&limit={int(limit)}&offset={int(offset)}&select=*")

    async def trade_by_id(self, rid):
        return await self.one(f"member_trades?id=eq.{urlq(str(rid), safe='')}&select=*&limit=1")

    async def user_orders(self, uid, limit=50):
        return await self.rows(f"sp_orders?user_id=eq.{urlq(str(uid), safe='')}&order=created_at.desc&limit={limit}&select=*")

    async def pesapal_order(self, reference, uid=None):
        query = f"environment=eq.{PESAPAL_CONFIG.environment}&reference=eq.{reference}"
        if uid:
            query += f"&user_id=eq.{urlq(uid, safe='')}"
        return await self.one(f"sp_pesapal_orders?{query}&limit=1")

    async def pesapal_payment(self, tracking_id):
        return await self.one(f"sp_pesapal_payments?environment=eq.{PESAPAL_CONFIG.environment}"
                              f"&tracking_id=eq.{tracking_id}&select=order_reference,is_renewal&limit=1")

    async def pesapal_checkout(self, uid, request_id, plan, currency, amount, start, end):
        return await self._req("POST", "rpc/sp_create_pesapal_order", {
            "p_user_id": uid, "p_request_id": request_id, "p_environment": PESAPAL_CONFIG.environment,
            "p_plan": plan, "p_amount": str(amount), "p_currency": currency,
            "p_renewal_start": start.isoformat() if start else None, "p_renewal_end": end.isoformat() if end else None,
        }, "return=representation")

    async def bind_pesapal_checkout(self, reference, tracking_id, redirect_url):
        query = (f"environment=eq.{PESAPAL_CONFIG.environment}&reference=eq.{reference}"
                 f"&or=(tracking_id.is.null,tracking_id.eq.{tracking_id})")
        rows = await self._req("PATCH", f"sp_pesapal_orders?{query}", {
            "tracking_id": tracking_id, "redirect_url": redirect_url,
        }, "return=representation")
        if not rows:
            raise PesapalError("Pesapal tracking ID is already assigned")
        return rows[0]

    async def pesapal_history(self, uid=None, limit=50):
        query = f"environment=eq.{PESAPAL_CONFIG.environment}&limit={limit}"
        orders_query = query
        payments_query = query + "&is_renewal=eq.true"
        if uid:
            user_id = urlq(uid, safe="")
            orders_query += f"&user_id=eq.{user_id}"
            payments_query += f"&sp_pesapal_orders.user_id=eq.{user_id}"
        orders, renewals = await asyncio.gather(
            self.rows(f"sp_pesapal_orders?{orders_query}&order=created_at.desc"),
            self.rows(f"sp_pesapal_payments?{payments_query}&order=updated_at.desc"
                      "&select=status,updated_at,paid_at,sp_pesapal_orders!inner(reference,plan,amount,currency)"),
        )
        history = [{**pesapal_order_summary(order), "created_at": order["created_at"]} for order in orders]
        for payment in renewals:
            order = payment["sp_pesapal_orders"]
            history.append({**pesapal_order_summary({**order, "status": payment["status"]}),
                            "created_at": payment["paid_at"] or payment["updated_at"], "is_renewal": True})
        return sorted(history, key=lambda order: order["created_at"], reverse=True)[:limit]

    async def auth_email(self, uid):
        try:
            async with self.s.get(f"{SUPABASE_URL}/auth/v1/users/{urlq(uid, safe='')}", headers=self._h(), timeout=HTTP) as r:
                return ((await r.json()).get("email") or "").lower() if r.status == 200 else ""
        except Exception:
            return ""


# ── CACHES & RATE LIMIT ───────────────────────────────────────────────
_sess_cache, _tier_cache, _bal_cache, _jwt_cache, _admin_email_cache, _RL_BUCKETS = {}, {}, {}, {}, {}, {}
_floating_pnl_reports = {}
_worker_account_cache = {}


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
        _worker_account_cache.pop(uid, None)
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
        if request.method in ("GET", "HEAD"):
            bucket, limit = "mt5cred_read", 120
        else:
            bucket, limit = "mt5cred_write_ip", 60
    elif request.path.startswith("/api/mt5/"):
        if request.path == "/api/mt5/bridge-key":
            bucket, limit = "mt5key", 10
        else:
            bucket, limit = "mt5", 180
    elif request.path.startswith("/api/admin/"):
        bucket, limit = "admin", 45
    elif request.method == "POST" and request.path in ("/auth/exchange", "/api/orders", "/api/token-link", "/api/trade/close", "/api/link/revoke", "/api/billing/pesapal/checkout", "/api/trade/open"):
        bucket, limit = "strict", 15
    else:
        bucket, limit = "api", 120
    return _take_rate_limit(bucket, _client_ip(request), limit)


def _take_rate_limit(bucket, subject, limit):
    key = f"{bucket}:{subject}"
    t = time.time()
    _prune_rl_buckets(t)
    arr = [ts for ts in _RL_BUCKETS.get(key, []) if ts > t - 60.0]
    if len(arr) >= limit:
        _RL_BUCKETS[key] = arr
        return max(1, int(60 - (t - arr[0]) + 0.99))
    arr.append(t)
    _RL_BUCKETS[key] = arr
    return None


def _rate_limited_response(retry_after):
    return web.json_response({"error": "rate_limited", "retry_after": retry_after}, status=429,
                             headers={"Retry-After": str(retry_after)})


@web.middleware
async def cors(request, handler):
    origin = request.headers.get("Origin", "").rstrip("/")
    allowed = _allowed_origins()
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
    else:
        ra = _rate_limit_check(request)
        if ra is not None:
            resp = _rate_limited_response(ra)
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
                if is_user_suspended(user):
                    return None, 403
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
                    if not user or (row.get("sp_user_id") and user.get("id") != row.get("sp_user_id")):
                        return None
                return row
    if not MT5_MANAGED_ENABLED:
        return None
    # A managed MT5 seat can authenticate without a linked Deriv Options account.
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
    t = (await compute_subscription(store, uid))["tier"]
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


async def compute_subscription(store: Store, uid: str, prof: dict = None, user: dict = None) -> dict:
    profile = (await store.access_profile(uid, prof) or {}) if uid else {}
    tier = (profile.get("tier") or "guest").lower()
    if uid and user and user.get("id") == uid and is_admin_user(user, prof):
        if tier != "institution" or profile.get("tier_expires_at"):
            await store.upsert("sp_profiles", {"id": uid, "tier": "institution", "tier_expires_at": None}, "id")
            cache_drop(uid=uid)
        tier = "institution"
    sub = _subscription_for_tier(tier, profile.get("tier_expires_at"))
    sub["demo_only"] = not (MT5_MANAGED_ENABLED and uid and entitled(sub["tier"]) and not sub["expired"])
    return sub


def _subscription_for_tier(tier, raw_expiry):
    if not entitled(tier):
        tier = "guest"
    subscription = {"tier": tier, "expires_at": None, "hours_left": None,
                    "expiring_soon": False, "expired": False, "lifetime": tier == "institution",
                    "unlimited": tier == "institution", "demo_only": True}
    if tier == "institution" or not raw_expiry:
        return subscription
    expiry = parse_iso(raw_expiry)
    seconds_left = (expiry - now()).total_seconds()
    if seconds_left <= 0:
        subscription.update(tier="guest", expires_at=iso(expiry), hours_left=0.0, expired=True, demo_only=False)
    elif tier != "guest":
        subscription.update(expires_at=iso(expiry), hours_left=round(seconds_left / 3600, 1),
                            expiring_soon=seconds_left <= 48 * 3600)
    return subscription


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


def is_user_suspended(user):
    until = (user or {}).get("banned_until")
    metadata = (user or {}).get("app_metadata") or {}
    return bool(metadata.get("sp_suspended") or (until and parse_iso(until) > now()))


def is_admin_user(user: dict, prof: dict = None) -> bool:
    if not is_email_confirmed(user):
        return False
    email = ((user or {}).get("email") or "").strip().lower()
    return bool(email and email in ADMIN_EMAILS) if ADMIN_EMAILS else bool((prof or {}).get("is_admin"))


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


def _managed_accounts(links, loginid, member):
    equity = _cfd_equity(member)
    accounts = []
    if member and (member.get("mt5_login") or equity is not None):
        accounts.append({
            "account_id": loginid,
            "balance": equity,
            "currency": member.get("currency") or "USD",
            "account_type": norm_acct_type(member.get("mt5_account_type") or member.get("account_type"), loginid),
            "status": member.get("mt5_status") or "disconnected",
            "category": "cfd",
            "label": member.get("mt5_server") or "CFDs / MT5",
        })
    return {
        "linked": bool(links),
        "deriv_reachable": True,
        "token_expired": False,
        "wallets_scope_missing": False,
        "summary": {"cfd_balance": equity, "total_balance": equity,
                    "currency": accounts[0]["currency"] if accounts else None,
                    "mt5_configured": bool(member and member.get("mt5_password_enc"))},
        "accounts": accounts,
        "links": links,
        "fetched_at": iso(now()),
    }


async def accounts_handler(request):
    session = request.app["http"]
    store = Store(session)
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    uid = row.get("sp_user_id") or ""
    if MT5_MANAGED_ENABLED and uid:
        links, tier = await asyncio.gather(store.links(uid), tier_cached(store, uid))
        primary = next((link for link in links if link.get("is_primary")), links[0] if links else None)
        loginid = primary["deriv_loginid"] if primary else None
        member = await store.member(loginid) if loginid else None
        return web.json_response({**_managed_accounts(links, loginid, member), "tier": tier})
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
    managed_accounts = MT5_MANAGED_ENABLED and bool(row.get("sp_user_id"))
    if managed_accounts:
        uid = row["sp_user_id"]
        links, sub = await asyncio.gather(store.links(uid), compute_subscription(store, uid))
        primary = next((link for link in links if link.get("is_primary")), links[0] if links else None)
        prim = primary["deriv_loginid"] if primary else ""
    else:
        loginid, uid, tier = await identity_for(store, row)
        links, sub = await asyncio.gather(
            store.links(uid) if uid else asyncio.sleep(0, result=[]),
            compute_subscription(store, uid) if uid else asyncio.sleep(0, result={"tier": tier, "expired": False, "demo_only": tier == "test", "unlimited": tier == "institution"}),
        )
        prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None) or loginid
    tier = sub["tier"]
    try:
        tlim = min(500, max(0, int(request.query.get("trades_limit", "80"))))
    except ValueError:
        tlim = 80
    raw_member, trades = await asyncio.gather(
        store.member(prim) if prim else asyncio.sleep(0, result=None),
        store.trades(prim, tlim) if (prim and tlim > 0) else asyncio.sleep(0, result=[]),
    )
    positions = None
    if managed_accounts and prim and tlim > 0:
        if len(trades) == tlim:
            positions = await store.active_trades(prim)
        else:
            positions = [dict(t) for t in trades if t.get("status") in ("pending_open", "open", "closing")]
    if positions:
        for position in positions:
            pnl = position.get("floating_pnl")
            confirmed = cache_get(_floating_pnl_reports, str(position["id"]), FLOATING_PNL_TTL)
            position["floating_pnl_live"] = pnl is not None and confirmed == float(pnl)
    member = _scrub_member(raw_member) if raw_member else None
    mt5_sum = _mt5_managed_summary(raw_member)
    return web.json_response({
        "account_snapshot": _managed_accounts(links, prim, raw_member) if managed_accounts else None,
        "member": member,
        "mt5_managed": mt5_sum,
        "selected_symbols": mt5_sum.get("selected_symbols") or [],
        "trades": trades,
        "active_positions": positions,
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
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    action = _clean_text(body.get("action"), 24).lower()
    if action not in ALLOWED_TRADE_ACTIONS:
        return web.json_response({"error": "unknown_action"}, status=400)
    active = action in ("start", "resume", "restart")
    sub = await compute_subscription(store, uid)
    if active and not entitled(sub["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    member = await store.member(target) or {}
    if member.get("sp_user_id") != uid:
        return web.json_response({"error": "no_linked_account"}, status=403)
    if active and member.get("mt5_account_type") == "real":
        jwt = request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", "")
        user, _ = await supabase_user(session, jwt)
        if (not user or user.get("id") != uid or not is_email_confirmed(user) or sub.get("demo_only")
                or (_user_has_verified_mfa(user) and _jwt_aal(jwt) != "aal2")):
            return web.json_response({"error": "real_trading_restricted"}, status=403)
    if active and member.get("mt5_execution_mode") == "managed_mt5" and not _managed_mt5_ready(member):
        return web.json_response({
            "error": "mt5_worker_not_ready",
            "detail": "Connect the selected MT5 account and wait for its status to show Connected before resuming.",
        }, status=409)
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
    if req_mode in ("demo", "real") and not target:
        seats = await store.rows(
            f"sp_members?sp_user_id=eq.{urlq(uid, safe='')}&mt5_account_type=eq.{req_mode}"
            "&mt5_execution_mode=eq.managed_mt5&mt5_password_enc=not.is.null&select=user_id&order=user_id.asc"
        )
        targets = {l["deriv_loginid"] for l in links}
        target = next((s["user_id"] for s in seats if s["user_id"] in targets), "")
        if not target:
            return web.json_response({"error": "mt5_mode_not_linked"}, status=404)
    # Otherwise switch between linked Deriv/MT5 accounts
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "invalid_loginid"}, status=400)
    owned = await store.one(f"sp_deriv_links?user_id=eq.{urlq(uid, safe='')}&deriv_loginid=eq.{urlq(target, safe='')}&select=deriv_loginid&limit=1")
    if not owned:
        return web.json_response({"error": "not_linked"}, status=403)
    target_mem = await store.member(target) or {}
    t_type = norm_acct_type(target_mem.get("mt5_account_type") or target_mem.get("account_type") or "demo", target)
    if t_type == "real" and (sub.get("demo_only") or not _managed_mt5_account(target_mem)):
        return web.json_response({
            "error": "demo_only_plan",
            "detail": "Real trading requires a linked managed MT5 account and active access.",
        }, status=403)
    if prim == target:
        return web.json_response({"ok": True, "primary": target, "account_type": t_type,
                                  "running": bool(target_mem.get("is_active"))})
    if prim and prim != target and await store.active_trades(prim):
        return web.json_response({"detail": "Close the current account's positions before switching accounts."}, status=409)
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
    loginid, uid, _tier = await identity_for(store, row)
    if not entitled((await compute_subscription(store, uid))["tier"]):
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
    order_settings = {}
    if "mt5_positions_per_signal" in body or "mt5_profit_target" in body:
        member = await store.member(target)
        if not MT5_ORDER_SETTINGS or not _managed_mt5_account(member):
            return web.json_response({"detail": "Connect a managed MT5 account to change these order settings."}, status=409)
        if "mt5_positions_per_signal" in body:
            count = body["mt5_positions_per_signal"]
            if type(count) is not int or not 1 <= count <= rm:
                return web.json_response({"detail": "Positions per signal must be between 1 and the open-position limit."}, status=400)
            if count > 1 and member.get("mt5_hedging") is not True:
                return web.json_response({"detail": "Multiple positions per signal require an MT5 hedging account that allows individual position closes."}, status=409)
            order_settings["mt5_positions_per_signal"] = count
        if "mt5_profit_target" in body:
            target_amount = body["mt5_profit_target"]
            if target_amount is not None:
                target_amount = _finite_float(target_amount, 0.01, 1e7)
                if target_amount is None:
                    return web.json_response({"detail": "Enter a positive profit amount for early close."}, status=400)
                target_amount = round(target_amount, 2)
            order_settings["mt5_profit_target"] = target_amount
    patch.update(order_settings)
    if "custom_max_risk_usd" in body:
        patch["custom_max_risk_usd"] = cmr_val
    if sel_syms is not None:
        patch["selected_symbols"] = sel_syms if sel_syms else None
    try:
        await store.update("sp_members", f"user_id=eq.{urlq(target, safe='')}", patch)
    except Exception as exc:
        if order_settings or not _is_missing_column_err(exc):
            raise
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
        **order_settings,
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


def _valid_mt5_server(mode, server):
    name = str(server or "")
    if mode == "demo":
        return name.casefold() == MT5_DEMO_SERVER.casefold()
    return bool(mode == "real" and "demo" not in name.casefold()
                and re.fullmatch(r"Deriv[A-Za-z0-9._-]{2,59}", name, re.I))


def _managed_mt5_account(member):
    return bool(member and member.get("mt5_execution_mode") == "managed_mt5"
                and _valid_mt5_server(member.get("mt5_account_type"), member.get("mt5_server")))


def _managed_mt5_ready(member):
    if (not _managed_mt5_account(member) or not member.get("mt5_password_enc")
            or member.get("mt5_status") != "connected"):
        return False
    try:
        age = (now() - parse_iso(member.get("mt5_last_heartbeat"))).total_seconds()
    except (ValueError, TypeError):
        return False
    return 0 <= age <= 45


async def trade_open_handler(request):
    session = request.app["http"]
    store = Store(session)
    jwt = request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "signin_required"}, status=status)
    if not is_email_confirmed(user):
        return web.json_response({"error": "confirmed_email_required"}, status=403)
    if _user_has_verified_mfa(user) and _jwt_aal(jwt) != "aal2":
        return web.json_response({"error": "mfa_required"}, status=403)
    uid = user["id"]
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    symbol = _clean_text(body.get("symbol"), 24)
    side = _clean_text(body.get("direction"), 8).upper()
    if symbol not in ALLOWED_SYMBOLS_SET or side not in ("BUY", "SELL"):
        return web.json_response({"error": "invalid_order_params"}, status=400)
    spec = MT5_MIN_LOT_SPECS[symbol]
    lots = _finite_float(body.get("lots"), spec["min_lot"], spec["max_lot"])
    stop = _finite_float(body.get("sl_price"), 0.00000001, 1e9)
    take = _finite_float(body.get("tp_price"), 0.00000001, 1e9)
    if lots is None or stop is None or take is None:
        return web.json_response({"error": "invalid_order", "detail": "Enter a valid lot size, stop loss, and take profit."}, status=400)
    links, sub = await asyncio.gather(store.links(uid), compute_subscription(store, uid, user=user))
    if not entitled(sub["tier"]) or sub.get("expired"):
        return web.json_response({"error": "not_entitled"}, status=403)
    target = next((link["deriv_loginid"] for link in links if link.get("is_primary")),
                  links[0]["deriv_loginid"] if links else "")
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    member, (status, market, _), positions = await asyncio.gather(
        store.member(target),
        _engine_request(session, "GET", "/market?sym="+urlq(symbol, safe="")),
        store.rows(f"member_trades?member_id=eq.{urlq(target, safe='')}&status=in.(open,pending_open,closing)&select=symbol&limit=501"),
    )
    if not MT5_MANAGED_ENABLED or not _managed_mt5_ready(member) or member.get("sp_user_id") != uid:
        return web.json_response({"error": "mt5_worker_not_ready", "detail": "Connect a Deriv MT5 account before placing a trade."}, status=409)
    account_type = member["mt5_account_type"]
    if account_type == "real" and sub["demo_only"]:
        return web.json_response({"error": "real_trading_restricted"}, status=403)
    balance = _cfd_equity(member)
    if balance is None or balance <= 0:
        return web.json_response({"error": "mt5_equity_unavailable", "detail": "MT5 must report positive CFD equity before you can open a position."}, status=409)
    if symbol in LOCKED_BELOW_100 and balance < 100:
        return web.json_response({"error": "symbol_balance_locked"}, status=403)
    quote = market.get("markets", {}).get(symbol, {}) if status == 200 else {}
    price = _finite_float(quote.get("last"), 0.00000001, 1e9)
    age = _finite_float(market.get("tick_age_sec"), 0, 15) if status == 200 else None
    if price is None or age is None or market.get("running") is not True:
        return web.json_response({"error": "market_quote_unavailable"}, status=503)
    if not (stop < price < take if side == "BUY" else take < price < stop):
        return web.json_response({"error": "invalid_protective_prices", "detail": "Place the stop loss and take profit on opposite sides of the live quote."}, status=400)
    tier_info = tier_info_for_balance(balance)
    lots = round(math.floor(lots / spec["lot_step"] + 1e-9) * spec["lot_step"], 8)
    usd_per_point = lots * spec["contract_size"]
    risk = abs(price-stop)*usd_per_point
    max_risk = tier_info["max_risk_usd"]
    if lots < spec["min_lot"] or risk > balance or (max_risk is not None and risk > max_risk):
        return web.json_response({"error": "risk_limit", "detail": "This order exceeds the MT5 position risk limit."}, status=400)
    max_positions = tier_info["max_open_positions"]
    if any(position["symbol"] == symbol for position in positions) or (max_positions is not None and len(positions)>=max_positions):
        return web.json_response({"error": "position_limit"}, status=409)
    order = {
        "member_id": target, "symbol": symbol, "direction": side, "stake": round(risk, 4),
        "lots": lots, "contract_size": spec["contract_size"], "usd_per_pt": usd_per_point,
        "execution_mode": "manual_mt5", "grade": "MANUAL", "tier_label": tier_info["label"],
        "entry_price": price, "sl_price": stop, "tp_price": take,
        "contract_id": "MAN-"+secrets.token_hex(10), "status": "pending_open",
        "account_type": account_type, "floating_pnl": 0.0,
    }
    if MT5_ORDER_SETTINGS:
        max_open = min(int(member.get("max_positions") or 2), max_positions or 12)
        rows = await store._req("POST", "rpc/sp_queue_mt5_orders", {
            "p_rows": [{**order, "mt5_batch_slot": 1}], "p_max_open": max_open,
        }, "return=representation")
        if not rows:
            return web.json_response({"error": "position_limit"}, status=409)
        trade = rows[0]
    else:
        trade = await store.insert("member_trades", order)
    if not trade:
        return web.json_response({"error": "order_not_queued"}, status=503)
    return web.json_response({"ok": True, "trade": trade, "execution_mode": "manual_mt5", "status": "pending_open"})


async def trade_close_handler(request):
    """User can close any of their own open/pending CFD positions at any time."""
    session, store = request.app["http"], Store(request.app["http"])
    row = await load_session(store, request)
    if not row:
        return web.json_response({"error": "no_session"}, status=401)
    loginid, uid, _tier = await identity_for(store, row)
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

    t_status = str(trade.get("status") or "")
    exec_mode = str(trade.get("execution_mode") or "")
    if exec_mode in ("managed_mt5", "manual_mt5"):
        if t_status == "pending_open":
            return web.json_response({"error": "mt5_fill_pending", "detail": "Waiting for MT5 to confirm the fill before it can be closed."}, status=409)
        if t_status == "open":
            key = urlq(trade["member_id"], safe="")
            changed = await store._req(
                "PATCH",
                f"member_trades?id=eq.{urlq(trade_id, safe='')}&member_id=eq.{key}&status=eq.open",
                {"status": "closing", "close_requested_at": iso(now())},
                "return=representation",
            )
            if not changed:
                latest = await store.trade_by_id(trade_id)
                if not latest or latest.get("member_id") != trade["member_id"] or latest.get("status") != "closing":
                    return web.json_response({"error": "trade_not_open"}, status=409)
        return web.json_response({"ok": True, "trade_id": trade_id, "status": "closing", "queued_for_mt5": True})

    # The engine owns paper positions and the legacy CFD bridge.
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
    if exec_mode == "cfd_ea_bridge" or ticket.isdigit():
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
    loginid, uid, _tier = await identity_for(store, row)
    if not entitled((await compute_subscription(store, uid))["tier"]):
        return web.json_response({"error": "not_entitled"}, status=403)
    links = await store.links(uid) if uid else []
    target = next((l["deriv_loginid"] for l in links if l.get("is_primary")), loginid)
    if not LOGINID_RE.fullmatch(target):
        return web.json_response({"error": "no_linked_account"}, status=400)
    body = await _safe_json(request) or {}
    mt5_login = _clean_text(body.get("mt5_login"), 32)
    if mt5_login and not MT5_BRIDGE_LOGIN_RE.fullmatch(mt5_login):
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
    member = await store.member_by_bridge_hash(sha(key))
    return member if member and member.get("mt5_execution_mode") != "managed_mt5" else None


async def mt5_poll_handler(request):
    """MT5 EA polls for pending CFD opens and user-requested closes."""
    store = Store(request.app["http"])
    m = await _auth_mt5_member(store, request)
    if not m:
        return web.json_response({"error": "invalid_bridge_key"}, status=401)
    lid = m["user_id"]
    uid = m.get("sp_user_id")
    if not uid:
        link = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(lid, safe='')}&select=user_id&limit=1")
        uid = (link or {}).get("user_id")
    active = bool(m.get("is_active")) and entitled((await compute_subscription(store, uid))["tier"])
    states = "pending_open,closing" if active else "closing"
    rows = await store.rows(
        f"member_trades?member_id=eq.{urlq(lid, safe='')}&status=in.({states})&order=opened_at.asc&limit=20&select=id,symbol,direction,lots,entry_price,sl_price,tp_price,contract_id,status,grade,tier_label"
    )
    return web.json_response({
        "ok": True,
        "member_id": lid,
        "is_active": active,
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
            if MT5_BRIDGE_LOGIN_RE.fullmatch(ml):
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
        match_trade = f"id=eq.{urlq(trade_id, safe='')}&member_id=eq.{urlq(lid, safe='')}"
        if event == "opened":
            ticket = _clean_text(body.get("ticket"), 32)
            if not TICKET_RE.fullmatch(ticket):
                return 400, {"error": "invalid_ticket"}
            entry_px = _finite_float(body.get("entry_price", t.get("entry_price") or 0), 0.0, 1e9)
            lots_v = _finite_float(body.get("lots", t.get("lots") or 0), 0.0, 10000.0)
            if entry_px is None or lots_v is None:
                return 400, {"error": "invalid_fill_numbers"}
            patch = {
                "status": "open",
                "contract_id": ticket,
                "mt5_ticket": ticket,
                "entry_price": entry_px,
                "lots": lots_v,
            }
            if t.get("contract_size"):
                patch["usd_per_pt"] = lots_v * float(t["contract_size"])
            await store.update("member_trades", match_trade + "&status=eq.pending_open", patch)
        elif event == "floating":
            fpnl = _finite_float(body.get("floating_pnl", 0), -1e7, 1e7)
            if fpnl is None:
                return 400, {"error": "invalid_pnl"}
            rounded = round(fpnl, 2)
            if t.get("status") in ("open", "closing"):
                patch = {"floating_pnl": rounded}
                if MT5_ORDER_SETTINGS and _managed_mt5_account(m):
                    for field in ("sl_price", "tp_price", "mt5_sl_pnl", "mt5_tp_pnl"):
                        if field not in body:
                            continue
                        lo, hi = (1e-8, 1e9) if field.endswith("_price") else (-1e8, 1e8)
                        value = _finite_float(body[field], lo, hi)
                        if body[field] is None or value is not None:
                            patch[field] = value
                changes = {field: value for field, value in patch.items() if t.get(field) != value}
                if changes:
                    await store.update("member_trades", match_trade + "&status=in.(open,closing)", changes)
                if len(_floating_pnl_reports) >= 2048 and trade_id not in _floating_pnl_reports:
                    oldest = min(_floating_pnl_reports, key=lambda key: _floating_pnl_reports[key][1])
                    _floating_pnl_reports.pop(oldest, None)
                cache_put(_floating_pnl_reports, trade_id, rounded)
        elif event == "closed":
            pnl_v = _finite_float(body.get("pnl", 0), -1e7, 1e7)
            exit_px = _finite_float(body.get("exit_price", 0), 0.0, 1e9)
            if pnl_v is None or exit_px is None:
                return 400, {"error": "invalid_close_numbers"}
            pnl = round(pnl_v, 4)
            closed = await store._req("PATCH", "member_trades?" + match_trade + "&status=in.(open,closing)", {
                "status": "closed",
                "exit_price": exit_px,
                "pnl": pnl,
                "floating_pnl": 0.0,
                "exit_reason": _clean_text(body.get("reason") or "CLOSED", 24).upper(),
                "closed_at": iso(now()),
            }, "return=representation")
            if closed:
                _floating_pnl_reports.pop(trade_id, None)
                await store.rpc("sp_bump_daily_pnl", {"p_user": lid, "p_delta": pnl})
        elif event == "failed":
            await store.update("member_trades", match_trade + "&status=eq.pending_open", {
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
    linked = await store.one(f"sp_members?sp_user_id=eq.{uid}&mt5_login=eq.{mt5_login}&mt5_account_type=eq.{acct_type}&select=user_id&limit=1")
    if linked:
        return linked["user_id"]
    prim = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None)
    if acct_type == "demo":
        current = prim or (links[0]["deriv_loginid"] if links else None)
        if current and (await store.member(current) or {}).get("mt5_account_type") != "real":
            return current
    # Allow paid users to connect MT5 directly even before Deriv OAuth linking
    target = f"MT5_{mt5_login}"
    existing = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(target, safe='')}&select=user_id&limit=1")
    if existing and existing.get("user_id") != uid:
        return None
    if not existing:
        await store._req("POST", "sp_deriv_links", {"user_id": uid, "deriv_loginid": target, "is_primary": not bool(links)}, prefer="resolution=ignore-duplicates")
        owner = await store.one(f"sp_deriv_links?deriv_loginid=eq.{urlq(target, safe='')}&select=user_id&limit=1")
        if not owner or owner.get("user_id") != uid:
            return None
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
        "servers": [MT5_DEMO_SERVER],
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
    if not is_email_confirmed(user):
        return web.json_response({"error": "confirmed_email_required"}, status=403)
    jwt = request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", "")
    if _user_has_verified_mfa(user) and _jwt_aal(jwt) != "aal2":
        return web.json_response({"error": "mfa_required"}, status=403)
    uid = user["id"]
    retry_after = _take_rate_limit("mt5cred_write_account", uid, 12)
    if retry_after is not None:
        return _rate_limited_response(retry_after)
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
    acct_type = "real" if _clean_text(body.get("mt5_account_type") or body.get("account_type") or "demo", 8).lower() == "real" else "demo"
    if acct_type == "real" and sub["demo_only"]:
        return web.json_response({"error": "real_trading_restricted", "detail": "Real MT5 trading requires an active managed MT5 seat."}, status=403)

    if not MT5_LOGIN_RE.fullmatch(mt5_login):
        return web.json_response({"error": "invalid_mt5_login", "detail": "Enter your numeric MT5 login ID (digits only)."}, status=400)
    if not _valid_mt5_server(acct_type, mt5_server):
        detail = MT5_DEMO_SERVER_ERROR if acct_type == "demo" else "Enter the exact real MT5 server shown in Deriv Trader's Hub."
        return web.json_response({"error": "invalid_mt5_server", "detail": detail}, status=400)
    if acct_type == "demo":
        mt5_server = MT5_DEMO_SERVER
    if mt5_password and (len(mt5_password) < 4 or len(mt5_password) > 128):
        return web.json_response({"error": "invalid_mt5_password", "detail": "MT5 password must be between 4 and 128 characters."}, status=400)

    links = await store.links(uid)
    primary = next((l["deriv_loginid"] for l in links if l.get("is_primary")), None)
    if primary and await store.active_trades(primary):
        return web.json_response({"detail": "Close the current account's positions before changing MT5 credentials."}, status=409)
    target = await _resolve_or_create_member_for_mt5(store, uid, mt5_login, acct_type)
    if not target:
        return web.json_response({"error": "mt5_login_in_use", "detail": "This MT5 login is already linked to another SyntheticPulse account."}, status=409)
    existing = await store.member(target) or {}
    if existing.get("sp_user_id") not in (None, "", uid):
        return web.json_response({"error": "mt5_login_in_use"}, status=409)
    if existing.get("mt5_password_enc") and existing.get("mt5_account_type") != acct_type:
        return web.json_response({"error": "mt5_login_in_use"}, status=409)
    if await store.one(f"member_trades?member_id=eq.{urlq(target, safe='')}&status=in.(pending_open,open,closing)&select=id&limit=1"):
        return web.json_response({"error": "open_trades", "detail": "Close existing positions before changing the execution connection."}, status=409)
    has_existing_pw = bool(existing.get("mt5_password_enc"))
    same_account = (str(existing.get("mt5_login") or "") == mt5_login
                    and str(existing.get("mt5_server") or "").casefold() == mt5_server.casefold())
    if not mt5_password and not (has_existing_pw and same_account):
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
        "mt5_last_heartbeat": None,
        "is_active": False,
    }
    if MT5_ORDER_SETTINGS:
        patch["mt5_hedging"] = None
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

    await store.set_primary(uid, target)
    if primary and primary != target:
        await store.set_active(primary, False)
        asyncio.create_task(push_engine(session, primary, active=False, reload=True))
    _bal_cache.clear()
    cache_drop(uid=uid)
    asyncio.create_task(push_engine(session, target, reload=True))
    updated = await store.member(target)
    summary = _mt5_managed_summary(updated)
    return web.json_response({"ok": True, "loginid": target, "worker_status": _worker_status_summary(), "mt5": summary, **summary})


async def mt5_credentials_delete_handler(request):
    """Disconnect the selected MT5 account and preserve other linked accounts."""
    session, store = request.app["http"], Store(request.app["http"])
    user, auth_status = await supabase_user(session, request.headers.get("X-SP-JWT", "") or request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=auth_status)
    uid = user["id"]
    retry_after = _take_rate_limit("mt5cred_write_account", uid, 12)
    if retry_after is not None:
        return _rate_limited_response(retry_after)
    links = await store.links(uid)
    lid = next((l["deriv_loginid"] for l in links if l.get("is_primary")),
               links[0]["deriv_loginid"] if links else "")
    requested = _clean_text(request.query.get("loginid"), 48)
    if requested and requested != lid:
        return web.json_response({"detail": "The selected account changed. Refresh and try again."}, status=409)
    member = await store.member(lid) if lid else None
    if member and member.get("sp_user_id") == uid and member.get("mt5_execution_mode") == "managed_mt5":
        if await store.active_trades(lid):
            return web.json_response({"detail": "Close this account's positions and wait for pending orders before disconnecting."}, status=409)
        if member.get("is_active"):
            await store.set_active(lid, False)
            if await store.active_trades(lid):
                asyncio.create_task(push_engine(session, lid, active=False, reload=True))
                return web.json_response({"detail": "Trading is paused. An order is still in flight, so the account is still connected."}, status=409)
        await store.update("sp_members", f"user_id=eq.{urlq(lid, safe='')}&sp_user_id=eq.{urlq(uid, safe='')}", {
            "mt5_password_enc": None,
            "mt5_status": "disconnected",
            "mt5_last_error": "",
            "mt5_last_heartbeat": None,
            "is_active": False,
        })
        asyncio.create_task(push_engine(session, lid, active=False, reload=True))
    _bal_cache.clear()
    cache_drop(uid=uid)
    summary = _mt5_managed_summary(None)
    return web.json_response({"ok": True, "worker_status": _worker_status_summary(), "mt5": summary, **summary})


def _mt5_worker_ok(request):
    supplied = request.headers.get("X-SP-MT5-WORKER", "").strip()
    return bool(MT5_MANAGED_ENABLED and supplied and hmac.compare_digest(supplied, MT5_WORKER_SECRET))


async def mt5_worker_roster_handler(request):
    """Internal MT5 worker endpoint (X-SP-MT5-WORKER required). Returns decrypted credentials in-memory over HTTPS."""
    if not _mt5_worker_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    if not fernet:
        return web.json_response({"error": "vault_not_configured"}, status=503)
    _worker_state["last_roster_poll_ts"] = time.time()
    _worker_state["last_roster_poll_at"] = iso(now())
    store = Store(request.app["http"])
    columns = (
        "user_id,sp_user_id,mt5_login,mt5_server,mt5_account_type,mt5_password_enc,"
        "mt5_status,is_active,risk_pct,max_positions,daily_loss_limit,currency"
    )
    try:
        members = await _mt5_worker_roster(store, columns + ",selected_symbols")
    except Exception as exc:
        if not _is_missing_column_err(exc):
            raise
        try:
            members = await _mt5_worker_roster(store, columns)
        except Exception as exc:
            if _is_missing_column_err(exc):
                return web.json_response({"error": "migration_required"}, status=503)
            raise

    _worker_state["roster_count"] = len(members)
    return web.json_response({"ok": True, "count": len(members), "members": members, "server_time": iso(now())})


async def _mt5_worker_roster(store, columns):
    members = []
    query = (
        "sp_members?mt5_execution_mode=eq.managed_mt5&mt5_account_type=in.(demo,real)"
        f"&mt5_password_enc=not.is.null&select={columns}"
    )
    async for rows in store.pages(query, "user_id"):
        candidates = [r for r in rows if r.get("sp_user_id") and r.get("mt5_login")
                      and _valid_mt5_server(r.get("mt5_account_type"), r.get("mt5_server"))]
        if not candidates:
            continue
        user_ids = ",".join(urlq(str(uid), safe="") for uid in {r["sp_user_id"] for r in candidates})
        if PESAPAL_CONFIG:
            profiles = await store.rows(
                f"sp_pesapal_effective_access?environment=eq.{PESAPAL_CONFIG.environment}"
                f"&id=in.({user_ids})&select=id,tier,tier_expires_at"
            )
        else:
            try:
                profiles = await store.rows(f"sp_profiles?id=in.({user_ids})&select=id,tier,tier_expires_at")
            except Exception as exc:
                if not _is_missing_column_err(exc):
                    raise
                profiles = await store.rows(f"sp_profiles?id=in.({user_ids})&select=id,tier")
        allowed_users = {
            p["id"] for p in profiles
            if entitled(_subscription_for_tier(
                (p.get("tier") or "guest").lower(), p.get("tier_expires_at")
            )["tier"])
        }
        active_ids = {r["user_id"] for r in candidates if r["sp_user_id"] in allowed_users}
        restricted = [r["user_id"] for r in candidates if r["user_id"] not in active_ids]
        resuming = set()
        if restricted:
            ids = ",".join(urlq(lid, safe="") for lid in restricted)
            pending = (
                f"member_trades?member_id=in.({ids})&execution_mode=in.(managed_mt5,manual_mt5,cfd_ea_bridge)"
                "&status=in.(open,closing)&select=id,member_id"
            )
            async for positions in store.pages(pending, "id"):
                resuming.update(p["member_id"] for p in positions)
        for r in candidates:
            if r["user_id"] not in active_ids and r["user_id"] not in resuming:
                continue
            try:
                password = fernet.decrypt(r["mt5_password_enc"].encode()).decode()
            except Exception:
                await store.update("sp_members", f"user_id=eq.{urlq(r['user_id'], safe='')}", {
                    "mt5_status": "error",
                    "mt5_last_error": "Stored password could not be decrypted. Re-enter MT5 credentials.",
                })
                continue
            members.append({
                "member_id": r["user_id"],
                "mt5_login": str(r["mt5_login"]),
                "mt5_server": r["mt5_server"],
                "mt5_account_type": r["mt5_account_type"],
                "demo_only": r["mt5_account_type"] == "demo",
                "mt5_password": password,
                "is_active": bool(r.get("is_active")),
                "resume_first": r["user_id"] in resuming or r.get("mt5_status") == "connected",
                "risk_pct": float(r.get("risk_pct") or 1.0),
                "max_positions": int(r.get("max_positions") or 2),
                "daily_loss_limit": float(r.get("daily_loss_limit") or 10.0),
                "currency": str(r.get("currency") or "USD"),
                "selected_symbols": _normalize_selected_symbols(r.get("selected_symbols")),
            })
    return members


async def mt5_worker_heartbeat_handler(request):
    """Internal MT5 worker endpoint (X-SP-MT5-WORKER required). Updates login status, equity, and errors."""
    if not _mt5_worker_ok(request):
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
    member = await store.member(member_id)
    if not _managed_mt5_account(member):
        return web.json_response({"error": "managed_member_not_found"}, status=404)
    if body.get("mt5_login") and str(body["mt5_login"]) != str(member.get("mt5_login")):
        return web.json_response({"error": "mt5_login_changed"}, status=409)
    status = _clean_text(body.get("status") or "connected", 24).lower()
    if status not in ALLOWED_MT5_STATUSES:
        return web.json_response({"error": "invalid_status"}, status=400)
    if status == "connected" and member["mt5_account_type"] == "real" and body.get("mt5_account_type") != "real":
        return web.json_response({"error": "mt5_account_type_mismatch"}, status=409)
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
    if MT5_ORDER_SETTINGS and status == "connected":
        if isinstance(body.get("mt5_hedging"), bool):
            patch["mt5_hedging"] = body["mt5_hedging"]
        currency = _clean_text(body.get("currency"), 3).upper()
        if re.fullmatch(r"[A-Z]{3}", currency):
            patch["currency"] = currency
    if body.get("mt5_login"):
        ml = _clean_text(body.get("mt5_login"), 24)
        if MT5_LOGIN_RE.fullmatch(ml):
            patch["mt5_login"] = ml
    if body.get("mt5_server") and str(body["mt5_server"]).casefold() != str(member.get("mt5_server")).casefold():
        return web.json_response({"error": "mt5_server_changed"}, status=409)
    if status in ("auth_failed", "two_factor_required"):
        patch["is_active"] = False
    await store.update("sp_members", f"user_id=eq.{urlq(member_id, safe='')}", patch)
    _bal_cache.clear()
    asyncio.create_task(push_engine(session, member_id, reload=True))
    return web.json_response({"ok": True})


async def mt5_worker_orders_handler(request):
    """Internal MT5 worker endpoint (X-SP-MT5-WORKER required). Lists pending opens & closes."""
    if not _mt5_worker_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    member_id = _clean_text(request.query.get("member_id"), 48)
    if not LOGINID_RE.fullmatch(member_id):
        return web.json_response({"error": "invalid_member_id"}, status=400)
    store = Store(request.app["http"])
    m = await store.member(member_id)
    if not _managed_mt5_account(m):
        return web.json_response({"error": "member_not_found"}, status=404)
    uid = m.get("sp_user_id")
    sub = await compute_subscription(store, uid)
    access = cache_get(_worker_account_cache, uid, 10) if uid else False
    if access is None:
        status, user = await store.auth_admin("GET", "admin/users/"+urlq(uid, safe=""))
        access = status == 200 and is_email_confirmed(user) and not is_user_suspended(user)
        cache_put(_worker_account_cache, uid, access)
    eligible = bool(access and _managed_mt5_ready(m) and entitled(sub["tier"]) and not sub.get("expired")
                    and (m["mt5_account_type"] == "demo" or not sub["demo_only"]))
    active = bool(eligible and m.get("is_active"))
    key = urlq(member_id, safe="")
    mode = "in.(managed_mt5,cfd_ea_bridge,manual_mt5)"
    fields = "id,symbol,direction,lots,entry_price,sl_price,tp_price,contract_id,mt5_ticket,status,grade,tier_label,execution_mode"
    if MT5_ORDER_SETTINGS:
        fields += ",mt5_batch_key,mt5_batch_slot"
    states = "pending_open,closing,open" if active else "closing,open"
    rows = await store.rows(
        f"member_trades?member_id=eq.{key}&account_type=eq.{m['mt5_account_type']}&status=in.({states})&execution_mode={mode}&order=opened_at.asc&limit=40&select={fields}"
    )
    if eligible and not active:
        rows.extend(await store.rows(
            f"member_trades?member_id=eq.{key}&account_type=eq.{m['mt5_account_type']}&status=eq.pending_open&execution_mode=eq.manual_mt5&order=opened_at.asc&limit=10&select={fields}"
        ))
    return web.json_response({
        "ok": True,
        "member_id": member_id,
        "is_active": active,
        "manual_allowed": eligible,
        "profit_target": m.get("mt5_profit_target") if MT5_ORDER_SETTINGS else None,
        "orders": rows,
        "server_time": iso(now()),
    })


async def mt5_worker_report_handler(request):
    """Internal MT5 worker endpoint (X-SP-MT5-WORKER required). Reports fills, floating PnL, and closes."""
    if not _mt5_worker_ok(request):
        return web.json_response({"error": "unauthorized"}, status=401)
    session, store = request.app["http"], Store(request.app["http"])
    body = await _safe_json(request)
    if not body:
        return web.json_response({"error": "bad_request"}, status=400)
    member_id = _clean_text(body.get("member_id"), 48)
    if not LOGINID_RE.fullmatch(member_id):
        return web.json_response({"error": "invalid_member_id"}, status=400)
    m = await store.member(member_id)
    if not _managed_mt5_account(m):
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
    loginid, uid, _tier = await identity_for(store, row)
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
    rows = await store.trades_paged(loginid, since_iso=_since_iso_for_range(request.query.get("range", "all")),
                                    limit=limit + 1, offset=offset, closed_only=request.query.get("closed_only") == "1")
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
    orders = await store.user_orders(user["id"])
    if PESAPAL_CONFIG:
        orders.extend(await store.pesapal_history(user["id"]))
        orders = sorted(orders, key=lambda order: order.get("created_at") or "", reverse=True)[:50]
    return web.json_response(orders)


def pesapal_order_summary(order):
    return {"code": order["reference"], "plan": order["plan"], "price": str(order["amount"]),
            "currency": order["currency"], "method": "pesapal", "status": order["status"],
            "renewal_ends_on": order.get("renewal_ends_on")}


async def billing_plans_handler(request):
    config = PESAPAL_CONFIG
    if not config:
        return web.json_response({"plans": {}})
    return web.json_response({"environment": config.environment, "renewal_months": config.renewal_months,
                              "plans": {plan: {"amount": str(price), "currency": config.currency}
                                        for plan, price in config.prices.items()}})


async def pesapal_checkout_handler(request):
    pesapal = request.app["pesapal"]
    if not pesapal:
        return web.json_response({"error": "pesapal_unavailable"}, status=503)
    session = request.app["http"]
    jwt = request.headers.get("Authorization", "")
    user, status = await supabase_user(session, jwt)
    if not user:
        return web.json_response({"error": "signin_required"}, status=status)
    if not user.get("email") or not is_email_confirmed(user):
        return web.json_response({"error": "confirmed_email_required"}, status=403)
    if _user_has_verified_mfa(user) and _jwt_aal(jwt) != "aal2":
        return web.json_response({"error": "mfa_required"}, status=403)
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return web.json_response({"error": "invalid_checkout"}, status=400)
    plan, recurring = body.get("plan"), body.get("recurring", False)
    request_id = uuid_text(body.get("request_id"))
    config = pesapal.config
    if not request_id or not isinstance(plan, str) or plan not in config.prices or not isinstance(recurring, bool):
        return web.json_response({"error": "invalid_checkout"}, status=400)
    if recurring and (plan != "operator" or not config.renewal_months):
        return web.json_response({"error": "recurring_unavailable"}, status=400)

    store = Store(session)
    uid = user["id"]
    if (await compute_subscription(store, uid, user=user))["lifetime"]:
        return web.json_response({"error": "lifetime_access"}, status=409)
    today = now().date()
    start = add_months(today, 1) if recurring else None
    end = add_months(start, config.renewal_months - 1) if recurring else None
    order = await store.pesapal_checkout(uid, request_id, plan, config.currency, config.prices[plan], start, end)
    if order["plan"] != plan or bool(order["renewal_starts_on"]) != recurring:
        return web.json_response({"error": "checkout_conflict"}, status=409)
    if order["request_id"] != request_id and order["status"] in ("paid", "reversed"):
        return web.json_response({"error": "recurring_already_requested"}, status=409)
    if order["status"] == "pending" and not order["redirect_url"]:
        try:
            tracking_id, redirect_url = await pesapal.submit(order, user["email"])
            order = await store.bind_pesapal_checkout(order["reference"], tracking_id, redirect_url)
        except PesapalError as exc:
            log("WARN", "Pesapal checkout failed", reference=order["reference"], reason=str(exc))
            return web.json_response({"error": "pesapal_unavailable"}, status=502)
    result = pesapal_order_summary(order)
    if order["status"] == "pending" and order["redirect_url"]:
        result["redirect_url"] = order["redirect_url"]
    return web.json_response(result)


async def reconcile_pesapal(store, pesapal, order, tracking_id, *, recurring_notice=False, known_payment=None):
    data = await pesapal.status(tracking_id)
    payment = verified_payment(order, tracking_id, data, recurring_notice=recurring_notice, known_payment=known_payment)
    if payment and await store._req("POST", "rpc/sp_record_pesapal_payment", payment, "return=representation"):
        cache_drop(uid=order["user_id"])
        asyncio.create_task(push_engine(store.s, reload=True))


async def pesapal_check_handler(request):
    pesapal = request.app["pesapal"]
    if not pesapal:
        return web.json_response({"error": "pesapal_unavailable"}, status=503)
    session = request.app["http"]
    user, status = await supabase_user(session, request.headers.get("Authorization", ""))
    if not user:
        return web.json_response({"error": "signin_required"}, status=status)
    return await _check_pesapal_order(request, user["id"])


async def _check_pesapal_order(request, uid=None):
    pesapal = request.app["pesapal"]
    if not pesapal:
        return web.json_response({"error": "pesapal_unavailable"}, status=503)
    reference = request.match_info["reference"]
    store = Store(request.app["http"])
    order = await store.pesapal_order(reference, uid) if REFERENCE.fullmatch(reference) else None
    if not order:
        return web.json_response({"error": "order_not_found"}, status=404)
    if order["tracking_id"] and order["status"] != "reversed":
        try:
            await reconcile_pesapal(store, pesapal, order, order["tracking_id"])
            order = await store.pesapal_order(reference, uid)
        except PesapalError as exc:
            log("WARN", "Pesapal status check failed", reference=reference, reason=str(exc))
            return web.json_response({"error": "pesapal_unavailable"}, status=502)
    return web.json_response(pesapal_order_summary(order))


async def pesapal_ipn_handler(request):
    if request.method == "GET" and not request.query:
        return web.json_response({"ok": True})
    try:
        notice = dict(request.query) if request.method == "GET" else await request.json()
    except ValueError:
        notice = None
    if not isinstance(notice, dict):
        return web.json_response({"error": "invalid_notification"}, status=400)
    notification_type = notice.get("OrderNotificationType")
    tracking = notice.get("OrderTrackingId")
    tracking_id = uuid_text(tracking)
    reference = notice.get("OrderMerchantReference")
    if notification_type not in ("IPNCHANGE", "RECURRING") or not tracking_id or not isinstance(reference, str) or not 0 < len(reference) <= 128:
        return web.json_response({"error": "invalid_notification"}, status=400)
    reply = {"orderNotificationType": notification_type, "orderTrackingId": tracking,
             "orderMerchantReference": reference, "status": 200}
    pesapal = request.app["pesapal"]
    if not pesapal:
        return web.json_response({**reply, "status": 500})
    store = Store(request.app["http"])
    try:
        known = await store.pesapal_payment(tracking_id)
        order_reference = known["order_reference"] if known else reference
        order = await store.pesapal_order(order_reference) if REFERENCE.fullmatch(order_reference) else None
        if order:
            await reconcile_pesapal(store, pesapal, order, tracking_id,
                                    recurring_notice=notification_type == "RECURRING", known_payment=known)
    except (RuntimeError, aiohttp.ClientError, asyncio.TimeoutError) as exc:
        log("WARN", "Pesapal notification failed", tracking_id=tracking_id,
            reason=str(exc) if isinstance(exc, PesapalError) else type(exc).__name__)
        reply["status"] = 500
    return web.json_response(reply)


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


async def admin_pesapal_check_handler(request):
    store, user, error = await _require_admin(request)
    if error:
        return error
    response = await _check_pesapal_order(request)
    if response.status == 200:
        await _audit_admin(store, user, "pesapal_check", request.match_info["reference"])
    return response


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
    pesapal_orders = await store.pesapal_history(limit=200) if PESAPAL_CONFIG else []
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
        "orders": sorted([*orders, *pesapal_orders], key=lambda order: order.get("created_at") or "", reverse=True),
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
    active = body.get("active")
    if not isinstance(active, bool):
        return web.json_response({"error": "invalid_state"}, status=400)
    member = await store.member(lid)
    if not member:
        return web.json_response({"error": "member_not_found"}, status=404)
    if active:
        uid = uuid_text(member.get("sp_user_id"))
        if not uid:
            return web.json_response({"detail": "This MT5 account needs a linked website user."}, status=409)
        (status, user), subscription = await asyncio.gather(
            store.auth_admin("GET", "admin/users/"+uid), compute_subscription(store, uid))
        if status != 200 or is_user_suspended(user):
            return web.json_response({"detail": "Restore the user's sign-in access first."}, status=409)
        if not entitled(subscription["tier"]) or subscription["expired"]:
            return web.json_response({"detail": "Grant the user an access period before enabling trading."}, status=409)
        if member.get("mt5_account_type") == "real":
            return web.json_response({"detail": "The account owner must resume real-money trading from their own desk."}, status=409)
        if member.get("mt5_execution_mode") == "managed_mt5" and not _managed_mt5_ready(member):
            return web.json_response({"detail": "The user's MT5 terminal must be connected before enabling trading."}, status=409)
        if not (member.get("mt5_password_enc") or member.get("mt5_bridge_hash")):
            return web.json_response({"detail": "Connect an MT5 account before enabling trading."}, status=409)
    updated = await store._req("PATCH", f"sp_members?user_id=eq.{urlq(lid, safe='')}&select=user_id,is_active",
                               {"is_active": active}, "return=representation")
    if not updated:
        return web.json_response({"error": "member_not_found"}, status=404)
    await push_engine(request.app["http"], lid, active=active, reload=True)
    await _audit_admin(store, admin_user, "member_toggle", lid, {"active": active})
    return web.json_response({"ok": True, "loginid": lid, "active": active})


async def admin_users_handler(request):
    store, admin, err = await _require_admin(request)
    if err:
        return err
    if request.method == "POST":
        body = await _safe_json(request) or {}
        email = _clean_text(body.get("email"), 254).strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            return web.json_response({"detail": "Enter a valid email address."}, status=400)
        status, result = await store.auth_admin("POST", "invite?redirect_to="+urlq(INVITE_RETURN_URL, safe=""), {"email": email})
        if status >= 300:
            return web.json_response({"detail": _clean_text(result.get("msg") or result.get("message") or "The invitation could not be sent.", 180)}, status=status)
        await _audit_admin(store, admin, "user_invite", result.get("id") or email)
        return web.json_response({"ok": True})
    try:
        page = max(1, int(request.query.get("page", "1")))
    except ValueError:
        return web.json_response({"error": "invalid_page"}, status=400)
    search = _clean_text(request.query.get("q"), 254).strip()
    query = f"admin/users?page={page}&per_page=10"
    if search:
        query += "&filter="+urlq(search, safe="")
    status, result = await store.auth_admin("GET", query)
    if status != 200 or not isinstance(result.get("users"), list):
        return web.json_response({"detail": "The user directory is unavailable."}, status=502)
    users = [u for u in result["users"] if uuid_text(u.get("id"))]
    ids = ",".join(u["id"] for u in users)
    subscriptions = []
    accounts = []
    if ids:
        rows, subscriptions = await asyncio.gather(
            store.rows(f"sp_members?sp_user_id=in.({ids})&select=user_id,sp_user_id,is_active,account_type,mt5_account_type,mt5_status,cfd_balance,currency&order=user_id.asc"),
            asyncio.gather(*(compute_subscription(store, u["id"]) for u in users)),
        )
        accounts = rows
    entries = []
    for user, sub in zip(users, subscriptions):
        entries.append({
            "id": user["id"], "email": user.get("email") or "", "suspended": is_user_suspended(user),
            "verified": is_email_confirmed(user), "admin": is_admin_user(user, await store.safe_profile_select(user["id"]) if not ADMIN_EMAILS else None),
            "tier": sub["tier"], "expires_at": sub["expires_at"], "lifetime": sub["lifetime"],
            "accounts": [m for m in accounts if m["sp_user_id"] == user["id"]],
        })
    total = result.get("total")
    has_more = page * 10 < total if isinstance(total, int) else len(users) == 10
    return web.json_response({"users": entries, "page": page, "has_more": has_more})


async def admin_user_handler(request):
    store, admin, err = await _require_admin(request)
    if err:
        return err
    uid = uuid_text(request.match_info["uid"])
    if not uid:
        return web.json_response({"error": "invalid_user"}, status=400)
    body = await _safe_json(request) or {}
    action = body.get("action")
    path = "admin/users/"+uid
    status, user = await store.auth_admin("GET", path)
    if status != 200:
        return web.json_response({"error": "user_not_found"}, status=404)
    profile = await store.safe_profile_select(uid) or {}
    if uid == admin["id"] or is_admin_user(user, profile) or (user.get("email") or "").strip().lower() in ADMIN_EMAILS:
        return web.json_response({"detail": "Administrator access is managed separately."}, status=403)
    if action == "grant":
        amount, unit = body.get("amount"), body.get("unit")
        if type(amount) is not int or unit not in ("days", "months") or not 1 <= amount <= (3650 if unit == "days" else 120):
            return web.json_response({"detail": "Choose 1–3650 days or 1–120 months."}, status=400)
        sub = await compute_subscription(store, uid, profile)
        if sub["lifetime"]:
            return web.json_response({"detail": "This user already has lifetime access."}, status=409)
        base = now()
        if sub["expires_at"] and not sub["expired"]:
            base = max(base, parse_iso(sub["expires_at"]))
        expires = base + timedelta(days=amount) if unit == "days" else datetime.combine(add_months(base.date(), amount), base.timetz())
        current = await store.safe_profile_select(uid) or {}
        if current.get("tier") == "institution":
            return web.json_response({"detail": "This user already has lifetime access."}, status=409)
        await store.upsert("sp_profiles", {"id": uid, "tier": "operator", "tier_expires_at": iso(expires)}, "id")
        cache_drop(uid=uid)
        await _audit_admin(store, admin, "user_grant", uid, {"expires_at": iso(expires)})
        return web.json_response({"ok": True, "expires_at": iso(expires)})
    if action not in ("suspend", "restore", "delete"):
        return web.json_response({"error": "invalid_action"}, status=400)
    members = await store.rows(f"sp_members?sp_user_id=eq.{uid}&select=user_id")
    if action == "delete":
        ids = ",".join(urlq(m["user_id"], safe="") for m in members)
        if ids and await store.one(f"member_trades?member_id=in.({ids})&status=in.(pending_open,open,closing)&select=id&limit=1"):
            return web.json_response({"detail": "This user has positions or orders in flight. Close them before deleting the user."}, status=409)
    suspended = action != "restore"
    status, _ = await store.auth_admin("PUT", path, {
        "ban_duration": "876000h" if suspended else "none",
        "app_metadata": {"sp_suspended": suspended},
    })
    if status >= 300:
        return web.json_response({"detail": "Supabase could not update the user's sign-in access."}, status=502)
    cache_drop(uid=uid)
    if suspended:
        await store._req("DELETE", f"sp_sessions?sp_user_id=eq.{uid}")
        for key, (session, _) in list(_sess_cache.items()):
            if session.get("sp_user_id") == uid:
                cache_drop(token_hash=key)
        await store.update("sp_members", f"sp_user_id=eq.{uid}", {"is_active": False})
        await asyncio.gather(*(push_engine(request.app["http"], m["user_id"], active=False, reload=True) for m in members))
    if action == "delete":
        if ids and await store.one(f"member_trades?member_id=in.({ids})&status=in.(pending_open,open,closing)&select=id&limit=1"):
            return web.json_response({"detail": "A position or order is still open. Access is suspended and trading credentials were kept."}, status=409)
        await store.update("sp_members", f"sp_user_id=eq.{uid}", {
            "mt5_password_enc": None, "mt5_bridge_hash": None, "deriv_token": "",
            "mt5_status": "disconnected", "mt5_last_heartbeat": None,
        })
        status, _ = await store.auth_admin("DELETE", path, {"should_soft_delete": True})
        if status >= 300:
            return web.json_response({"detail": "Supabase could not delete the user. Their access is suspended."}, status=502)
    await _audit_admin(store, admin, "user_"+action, uid)
    return web.json_response({"ok": True})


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
    app["pesapal"] = Pesapal(app["http"], PESAPAL_CONFIG) if PESAPAL_CONFIG else None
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
    if MT5_MANAGED_ENABLED:
        app.router.add_get("/api/mt5/credentials", mt5_credentials_get_handler)
        app.router.add_post("/api/mt5/credentials", mt5_credentials_post_handler)
        app.router.add_delete("/api/mt5/credentials", mt5_credentials_delete_handler)
        app.router.add_get("/api/mt5/worker/roster", mt5_worker_roster_handler)
        app.router.add_post("/api/mt5/worker/heartbeat", mt5_worker_heartbeat_handler)
        app.router.add_get("/api/mt5/worker/orders", mt5_worker_orders_handler)
        app.router.add_post("/api/mt5/worker/report", mt5_worker_report_handler)
    app.router.add_post("/api/orders", create_order_handler)
    app.router.add_get("/api/orders", list_orders_handler)
    app.router.add_get("/api/billing/plans", billing_plans_handler)
    app.router.add_post("/api/billing/pesapal/checkout", pesapal_checkout_handler)
    app.router.add_get("/api/billing/pesapal/orders/{reference}", pesapal_check_handler)
    app.router.add_get(PESAPAL_IPN_PATH, pesapal_ipn_handler, allow_head=False)
    app.router.add_post(PESAPAL_IPN_PATH, pesapal_ipn_handler)
    app.router.add_post("/internal/refresh", internal_refresh_handler)
    app.router.add_post("/api/link/revoke", link_revoke_handler)
    app.router.add_post("/api/token-link", token_link_handler)
    app.router.add_get("/api/admin/overview", admin_overview_handler)
    app.router.add_post("/api/admin/billing/pesapal/orders/{reference}", admin_pesapal_check_handler)
    app.router.add_post("/api/admin/orders/approve", admin_approve_order_handler)
    app.router.add_post("/api/admin/orders/reject", admin_reject_order_handler)
    app.router.add_post("/api/admin/engine", admin_engine_handler)
    app.router.add_post("/api/admin/member", admin_member_handler)
    app.router.add_route("GET", "/api/admin/users", admin_users_handler)
    app.router.add_post("/api/admin/users", admin_users_handler)
    app.router.add_post("/api/admin/users/{uid}", admin_user_handler)
    app.router.add_route("OPTIONS", "/{tail:.*}", health_handler)
    return app


if __name__ == "__main__":
    log("BOOT", "sp-auth v6.1 hardened CFD", engine_compat="8.0", port=PORT, env=ENVIRONMENT, admin_mfa_mandatory=ADMIN_REQUIRE_MFA)
    web.run_app(make_app(), host=BIND_HOST, port=PORT, print=None)
