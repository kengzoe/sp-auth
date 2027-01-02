import asyncio
import json
import os
import re
from calendar import monthrange
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit
from uuid import UUID

import aiohttp


BASE_URLS = {
    "sandbox": "https://cybqa.pesapal.com/pesapalv3",
    "live": "https://pay.pesapal.com/v3",
}
REFERENCE = re.compile(r"SPP-[0-9a-f]{32}")
STATUSES = {"1": "paid", "2": "failed", "3": "reversed"}
TIMEOUT = aiohttp.ClientTimeout(total=8)


class PesapalError(RuntimeError):
    pass


def uuid_text(value):
    try:
        return str(UUID(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def money(value):
    try:
        result = Decimal(str(value))
        if 0 < result <= Decimal("9999999999.99") and result == result.quantize(Decimal("0.01")):
            return result.quantize(Decimal("0.01"))
    except InvalidOperation:
        pass
    return None


def https_url(value, hostname=None):
    if not isinstance(value, str) or any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value:
        return False
    try:
        url = urlsplit(value)
        return (url.scheme == "https" and bool(url.hostname) and url.username is None
                and url.port in (None, 443) and (hostname is None or url.hostname == hostname))
    except ValueError:
        return False


def add_months(day: date, months: int) -> date:
    year, month = divmod(day.year * 12 + day.month - 1 + months, 12)
    month += 1
    return date(year, month, min(day.day, monthrange(year, month)[1]))


@dataclass(frozen=True)
class PesapalConfig:
    environment: str
    consumer_key: str = field(repr=False)
    consumer_secret: str = field(repr=False)
    ipn_id: str
    return_url: str
    currency: str
    prices: dict
    renewal_months: int

    @classmethod
    def from_env(cls, return_url, default_prices):
        environment = os.environ.get("PESAPAL_ENVIRONMENT", "").strip().lower()
        if not environment:
            return None
        if environment not in BASE_URLS:
            raise ValueError("PESAPAL_ENVIRONMENT must be sandbox or live")
        key = os.environ.get("PESAPAL_CONSUMER_KEY", "").strip()
        secret = os.environ.get("PESAPAL_CONSUMER_SECRET", "").strip()
        ipn_id = uuid_text(os.environ.get("PESAPAL_IPN_ID", "").strip())
        if not (key and secret and ipn_id):
            raise ValueError("Set PESAPAL_CONSUMER_KEY, PESAPAL_CONSUMER_SECRET and a valid PESAPAL_IPN_ID")
        return_url = os.environ.get("PESAPAL_RETURN_URL", return_url).strip()
        if not https_url(return_url) or urlsplit(return_url).query or urlsplit(return_url).fragment:
            raise ValueError("PESAPAL_RETURN_URL must be an HTTPS URL without a query or fragment")
        currency = os.environ.get("PESAPAL_CURRENCY", "USD").strip().upper()
        if not re.fullmatch(r"[A-Z]{3}", currency):
            raise ValueError("PESAPAL_CURRENCY must be a three-letter currency code")
        prices = {}
        for plan, price in default_prices.items():
            name = f"PESAPAL_PRICE_{plan.upper()}"
            prices[plan] = money(os.environ.get(name, price if currency == "USD" else ""))
            if prices[plan] is None:
                raise ValueError(f"Set {name} to a valid amount in {currency}")
        try:
            renewal_months = int(os.environ.get("PESAPAL_RECURRING_MONTHS", "0"))
        except ValueError:
            raise ValueError("PESAPAL_RECURRING_MONTHS must be an integer between 0 and 120") from None
        if not 0 <= renewal_months <= 120:
            raise ValueError("PESAPAL_RECURRING_MONTHS must be between 0 and 120")
        return cls(environment, key, secret, ipn_id, return_url, currency, prices, renewal_months)


class Pesapal:
    def __init__(self, session, config):
        self.session = session
        self.config = config
        self.base_url = BASE_URLS[config.environment]
        self.checkout_host = urlsplit(self.base_url).hostname
        self._token = None
        self._expires = datetime.min.replace(tzinfo=timezone.utc)
        self._token_lock = asyncio.Lock()

    async def _request(self, method, path, *, token=None, **kwargs):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            async with self.session.request(method, f"{self.base_url}/api/{path}", headers=headers,
                                            timeout=TIMEOUT, allow_redirects=False, **kwargs) as response:
                data = await response.json(content_type=None, loads=lambda body: json.loads(body, parse_float=Decimal))
                if not isinstance(data, dict):
                    raise PesapalError("Invalid Pesapal response")
                return response.status, data
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            raise PesapalError("Pesapal request could not be completed") from exc

    async def _bearer(self, rejected=None):
        async with self._token_lock:
            now = datetime.now(timezone.utc)
            if self._token and self._token != rejected and now < self._expires:
                return self._token
            status, data = await self._request("POST", "Auth/RequestToken", json={
                "consumer_key": self.config.consumer_key, "consumer_secret": self.config.consumer_secret,
            })
            self._require_success(status, data)
            token = data.get("token")
            if not isinstance(token, str) or not token or any(c.isspace() for c in token):
                raise PesapalError("Missing Pesapal access token")
            try:
                expiry_text = re.sub(r"(\.\d{6})\d+", r"\1", str(data.get("expiryDate")))
                expiry = datetime.fromisoformat(expiry_text.replace("Z", "+00:00"))
                expiry = expiry.replace(tzinfo=timezone.utc) if expiry.tzinfo is None else expiry
            except ValueError:
                expiry = now
            self._expires = min(expiry - timedelta(seconds=30), now + timedelta(minutes=4))
            self._token = token
            return token

    @staticmethod
    def _require_success(status, data):
        if status != 200 or str(data.get("status")) != "200" or data.get("error"):
            raise PesapalError("Pesapal rejected the request")

    async def _authorized(self, method, path, **kwargs):
        token = await self._bearer()
        status, data = await self._request(method, path, token=token, **kwargs)
        error = data.get("error")
        if status == 401 or (isinstance(error, dict) and error.get("code") == "invalid_api_credentials_provided"):
            token = await self._bearer(rejected=token)
            status, data = await self._request(method, path, token=token, **kwargs)
        return status, data

    async def submit(self, order, email):
        payload = {
            "id": order["reference"], "amount": float(order["amount"]), "currency": order["currency"],
            "description": f"SyntheticPulse {order['plan'].title()} access",
            "callback_url": self.config.return_url, "cancellation_url": self.config.return_url + "#/pricing",
            "notification_id": self.config.ipn_id, "billing_address": {"email_address": email},
        }
        if order.get("renewal_starts_on"):
            payload["account_number"] = order["reference"]
            payload["subscription_details"] = {
                "start_date": date.fromisoformat(order["renewal_starts_on"]).strftime("%d-%m-%Y"),
                "end_date": date.fromisoformat(order["renewal_ends_on"]).strftime("%d-%m-%Y"),
                "frequency": "MONTHLY",
            }
        status, data = await self._authorized("POST", "Transactions/SubmitOrderRequest", json=payload)
        self._require_success(status, data)
        tracking_id = uuid_text(data.get("order_tracking_id"))
        redirect_url = data.get("redirect_url")
        if not tracking_id or not https_url(redirect_url, self.checkout_host) or data.get("merchant_reference") != order["reference"]:
            raise PesapalError("Pesapal returned an invalid checkout")
        return tracking_id, redirect_url

    async def status(self, tracking_id):
        status, data = await self._authorized("GET", "Transactions/GetTransactionStatus", params={
            "orderTrackingId": tracking_id,
        })
        error = data.get("error")
        pending = isinstance(error, dict) and str(error.get("message", "")).strip().lower() == "pending payment"
        if status == 200 and str(data.get("status_code")) == "0" and pending:
            return None
        self._require_success(status, data)
        if str(data.get("status_code")) not in STATUSES and str(data.get("status_code")) != "0":
            raise PesapalError("Unknown Pesapal payment state")
        return data if str(data["status_code"]) in STATUSES else None


def verified_payment(order, tracking_id, data, *, recurring_notice=False, known_payment=None):
    """Match a provider status response with its checkout and return the payment to record."""
    if data is None:
        return None
    status = STATUSES[str(data["status_code"])]
    if data.get("order_tracking_id") and uuid_text(data["order_tracking_id"]) != tracking_id:
        raise PesapalError("Pesapal tracking ID mismatch")
    reference = order["reference"]
    subscription = data.get("subscription_transaction_info")
    subscription = subscription if isinstance(subscription, dict) else {}
    if known_payment:
        is_renewal = known_payment["is_renewal"]
    elif tracking_id == order.get("tracking_id") or (not order.get("tracking_id") and data.get("merchant_reference") == reference):
        is_renewal = False
    else:
        is_renewal = recurring_notice or bool(subscription.get("account_reference"))

    if is_renewal:
        references = [value for value in (subscription.get("account_reference"), data.get("account_number")) if value]
        if not order.get("renewal_starts_on") or any(value != reference for value in references) or (not references and not known_payment):
            raise PesapalError("Pesapal renewal reference mismatch")
    elif data.get("merchant_reference") != reference or order.get("tracking_id") not in (None, tracking_id):
        raise PesapalError("Pesapal order reference mismatch")

    amount = money(data.get("amount"))
    currency = data.get("currency")
    if status == "paid":
        expected = money(order["amount"])
        if amount is None or amount != expected or currency != order["currency"]:
            raise PesapalError("Pesapal payment amount or currency mismatch")
        if is_renewal and "amount" in subscription and money(subscription["amount"]) != expected:
            raise PesapalError("Pesapal renewal amount mismatch")
    return {
        "p_order_reference": reference, "p_environment": order["environment"], "p_tracking_id": tracking_id,
        "p_is_renewal": is_renewal, "p_status": status, "p_amount": str(amount) if amount is not None else None,
        "p_currency": currency, "p_confirmation_code": str(data.get("confirmation_code") or "")[:128] or None,
    }
