import asyncio
import json
import unittest
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from unittest.mock import patch

from pesapal import Pesapal, PesapalConfig, PesapalError, add_months, verified_payment


REFERENCE = "SPP-00000000000000000000000000000001"
INITIAL = "534cc909-0912-4151-9866-e46e45dec173"
RENEWAL = "3eb7629a-94e1-44c3-acef-5bf7908004d0"
PRICES = {"test": 5, "operator": 20, "institution": 100}
ORDER = {"reference": REFERENCE, "tracking_id": INITIAL, "status": "pending", "environment": "sandbox",
         "plan": "operator", "amount": "20.00", "currency": "USD",
         "renewal_starts_on": "2027-02-28", "renewal_ends_on": "2027-04-28"}


def completed(**changes):
    return {"status": "200", "status_code": 1, "amount": Decimal("20.00"), "currency": "USD",
            "merchant_reference": REFERENCE, "order_tracking_id": INITIAL, "confirmation_code": "test-confirmation",
            **changes}


class PaymentTests(unittest.TestCase):
    def test_verified_order_and_chargeback(self):
        self.assertEqual(verified_payment(ORDER, INITIAL, completed())["p_status"], "paid")
        self.assertEqual(verified_payment(ORDER, INITIAL, completed(status_code=3))["p_status"], "reversed")
        self.assertIsNone(verified_payment(ORDER, INITIAL, None))

    def test_order_requires_expected_amount_currency_reference_and_tracking(self):
        for change in ({"amount": "19.99"}, {"currency": "KES"}, {"merchant_reference": "wrong"},
                       {"order_tracking_id": RENEWAL}):
            with self.subTest(change=change), self.assertRaises(PesapalError):
                verified_payment(ORDER, INITIAL, completed(**change))

    def test_checkout_callback_can_arrive_before_tracking_id_is_saved(self):
        order = {**ORDER, "tracking_id": None}
        status = completed(subscription_transaction_info={"account_reference": REFERENCE, "amount": 20})
        self.assertFalse(verified_payment(order, INITIAL, status)["p_is_renewal"])

    def test_recurring_charge_requires_its_provider_account(self):
        renewal = completed(merchant_reference="provider-renewal", order_tracking_id=RENEWAL,
                            subscription_transaction_info={"account_reference": REFERENCE, "amount": 20})
        self.assertTrue(verified_payment(ORDER, RENEWAL, renewal, recurring_notice=True)["p_is_renewal"])
        mismatched = {**renewal, "subscription_transaction_info": {"account_reference": "another-account", "amount": 20}}
        with self.assertRaises(PesapalError):
            verified_payment(ORDER, RENEWAL, mismatched, recurring_notice=True)
        one_time = {**ORDER, "renewal_starts_on": None}
        with self.assertRaises(PesapalError):
            verified_payment(one_time, RENEWAL, renewal, recurring_notice=True)

    def test_recurring_reversal_can_use_a_previously_verified_tracking_id(self):
        renewal = completed(status_code=3, order_tracking_id=RENEWAL, merchant_reference="provider-renewal")
        known = {"is_renewal": True, "order_reference": REFERENCE}
        self.assertTrue(verified_payment(ORDER, RENEWAL, renewal, known_payment=known)["p_is_renewal"])

    def test_month_end(self):
        self.assertEqual(add_months(date(2027, 1, 31), 1), date(2027, 2, 28))
        self.assertEqual(add_months(date(2027, 12, 31), 2), date(2028, 2, 29))

    def test_non_usd_currency_requires_prices(self):
        env = {"PESAPAL_ENVIRONMENT": "sandbox", "PESAPAL_CONSUMER_KEY": "test-key",
               "PESAPAL_CONSUMER_SECRET": "test-secret", "PESAPAL_IPN_ID": INITIAL, "PESAPAL_CURRENCY": "UGX"}
        with patch.dict("os.environ", env, clear=True), self.assertRaisesRegex(ValueError, "PESAPAL_PRICE_TEST"):
            PesapalConfig.from_env("https://example.test/index.html", PRICES)


class Response:
    def __init__(self, status, body):
        self.status = status
        self.body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def json(self, *, loads, **kwargs):
        return loads(json.dumps(self.body))


class Session:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return next(self.responses)


def token_response(token="test-token"):
    expiry = datetime.now(timezone.utc) + timedelta(minutes=4)
    return Response(200, {"status": "200", "token": token, "expiryDate": expiry.isoformat()})


def client(responses):
    config = PesapalConfig("sandbox", "test-key", "test-secret", INITIAL, "https://example.test/index.html", "USD", PRICES, 3)
    return Pesapal(Session(responses), config)


class ClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_credentials_and_fixed_checkout_schedule(self):
        url = "https://cybqa.pesapal.com/pesapaliframe/PesapalIframe3/Index/"
        pesapal = client([token_response(), Response(200, {"status": 200, "order_tracking_id": INITIAL,
                                                          "merchant_reference": REFERENCE, "redirect_url": url})])
        self.assertEqual(await pesapal.submit(ORDER, "customer@example.test"), (INITIAL, url))
        auth, submit = pesapal.session.calls
        self.assertFalse(auth[2]["allow_redirects"])
        self.assertNotIn("Authorization", auth[2]["headers"])
        self.assertEqual(submit[2]["headers"]["Authorization"], "Bearer test-token")
        self.assertEqual(submit[2]["json"]["amount"], 20)
        self.assertEqual(submit[2]["json"]["account_number"], REFERENCE)
        self.assertEqual(submit[2]["json"]["subscription_details"],
                         {"start_date": "28-02-2027", "end_date": "28-04-2027", "frequency": "MONTHLY"})

    async def test_declines_checkout_url_outside_the_selected_environment(self):
        pesapal = client([token_response(), Response(200, {"status": "200", "order_tracking_id": INITIAL,
                                                          "merchant_reference": REFERENCE,
                                                          "redirect_url": "https://pay.pesapal.com/iframe"})])
        with self.assertRaises(PesapalError):
            await pesapal.submit(ORDER, "customer@example.test")

    async def test_concurrent_checks_share_the_token_and_handle_pending(self):
        pending = {"status": "500", "status_code": 0, "error": {"message": "Pending Payment"}}
        pesapal = client([token_response(), Response(200, pending), Response(200, pending)])
        self.assertEqual(await asyncio.gather(pesapal.status(INITIAL), pesapal.status(RENEWAL)), [None, None])
        self.assertEqual(len(pesapal.session.calls), 3)

    async def test_expired_token_is_refreshed_once(self):
        invalid = {"status": "500", "error": {"code": "invalid_api_credentials_provided"}}
        pesapal = client([token_response(), Response(500, invalid), token_response("refreshed-token"),
                          Response(200, {"status": "200", "status_code": 2})])
        self.assertEqual((await pesapal.status(INITIAL))["status_code"], 2)
        self.assertEqual(pesapal.session.calls[-1][2]["headers"]["Authorization"], "Bearer refreshed-token")
