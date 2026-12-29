"""Stripe and Paddle checkout adapters for test mode only. Split from payments.py (ID-P359)."""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime

from .payment_rules import (
    CHECKOUT_MAX,
    MAX_BODY_BYTES,
    PADDLE_SANDBOX_API,
    PADDLE_SANDBOX_KEY,
    PADDLE_TRANSACTION,
    PAYMENT_INTENT,
    TEST_KEY,
    TEST_SESSION,
    CheckoutUnavailable,
    _https,
    _moment_text,
    _segment,
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class StripeTestCheckout:
    """Stripe Checkout adapter that refuses live keys. The same rules as cloud/checkout.mjs."""

    mode = "test"

    def __init__(self, *, secret_key: str, success_url: str, cancel_url: str, opener=None, timeout: int = 20):
        if not isinstance(secret_key, str) or not TEST_KEY.fullmatch(secret_key):
            raise TypeError("Yalnız test anahtarı kabul edilir")
        success, cancel = _https(success_url), _https(cancel_url)
        if not success or not cancel:
            raise TypeError("Geçersiz dönüş adresi")
        self._key = secret_key
        self._success = success
        self._cancel = cancel
        self._open = opener or urllib.request.build_opener(_NoRedirect).open
        self._timeout = timeout

    def create_session(self, *, order_id: str, plan: str, amount: int, currency: str, idempotency_key: str,
                       expires_at: int | None = None) -> dict:
        bad = CheckoutUnavailable("Ödeme oturumu doğrulanamadı")
        fields = [
            ("mode", "payment"),
            ("client_reference_id", _segment(order_id, "Teklif doğrulanamadı")),
            ("success_url", self._success),
            ("cancel_url", self._cancel),
            ("line_items[0][quantity]", "1"),
            ("line_items[0][price_data][currency]", currency.lower()),
            ("line_items[0][price_data][unit_amount]", str(amount)),
            ("line_items[0][price_data][product_data][name]", f"idpass {_segment(plan, 'Teklif doğrulanamadı')}"),
            # The approved price is in USD. Stripe's adaptive pricing would charge another currency.
            ("adaptive_pricing[enabled]", "false"),
        ]
        if expires_at is not None:
            if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= 0:
                raise CheckoutUnavailable("Teklif doğrulanamadı")
            fields.append(("expires_at", str(expires_at)))
        form = urllib.parse.urlencode(fields).encode("ascii")
        session = self._call(urllib.request.Request(
            "https://api.stripe.com/v1/checkout/sessions", data=form, method="POST",
            headers={"Authorization": f"Bearer {self._key}", "Content-Type": "application/x-www-form-urlencoded",
                     "Idempotency-Key": _segment(idempotency_key, "Teklif doğrulanamadı")},
        ))
        if not isinstance(session, Mapping) or not isinstance(session.get("id"), str):
            raise bad
        if not TEST_SESSION.fullmatch(session["id"]) or session.get("livemode") is not False:
            raise bad
        url = _https(session.get("url"))
        if not url or not url.startswith("https://checkout.stripe.com/"):
            raise bad
        expires = session.get("expires_at")
        if isinstance(expires, bool) or not isinstance(expires, int) or expires <= 0:
            raise bad
        return {"id": session["id"], "url": url, "expires_at": _moment_text(datetime.fromtimestamp(expires, UTC))}

    def _call(self, request):
        try:
            response = self._open(request, timeout=self._timeout)
            status = getattr(response, "status", None)
            body = response.read(MAX_BODY_BYTES)
        except Exception:  # noqa: BLE001 - any transport failure is the same answer for the customer
            raise CheckoutUnavailable("Ödeme sağlayıcısı yanıt vermedi") from None
        if status != 200:
            raise CheckoutUnavailable("Ödeme sağlayıcısı yanıt vermedi")
        try:
            return json.loads(body)
        except ValueError:
            raise CheckoutUnavailable("Ödeme oturumu doğrulanamadı") from None

    def payment_view(self, payment_intent: str) -> dict:
        """Stripe's payment with its charge and balance transaction. Only reads. Test mode only."""
        if not isinstance(payment_intent, str) or not PAYMENT_INTENT.fullmatch(payment_intent):
            raise CheckoutUnavailable("Ödeme kimliği geçersiz")
        query = urllib.parse.urlencode({"expand[]": "latest_charge.balance_transaction"})
        answer = self._call(urllib.request.Request(
            f"https://api.stripe.com/v1/payment_intents/{payment_intent}?{query}", method="GET",
            headers={"Authorization": f"Bearer {self._key}"},
        ))
        if not isinstance(answer, Mapping) or answer.get("livemode") is not False:
            raise CheckoutUnavailable("Ödeme kaydı doğrulanamadı")
        return dict(answer)


class PaddleTestCheckout:
    """Paddle Billing adapter for the sandbox. The same interface as StripeTestCheckout.

    Paddle is the merchant of record. The approved price excludes tax, so the price uses tax_mode
    "external" and Paddle adds the buyer's sales tax on top. Paddle keeps and pays that tax.
    Paddle has no idempotency key. One invoice row and its organization lock keep one transaction.
    checkout_url is the panel's own payment page. Paddle.js opens the card form on that page.
    """

    mode = "test"
    name = "paddle"

    def __init__(self, *, api_key: str, checkout_url: str, opener=None, timeout: int = 20,
                 clock=lambda: datetime.now(UTC)):
        if not isinstance(api_key, str) or not PADDLE_SANDBOX_KEY.fullmatch(api_key):
            raise TypeError("Yalnız Paddle deneme anahtarı kabul edilir")
        page = _https(checkout_url)
        if not page or urllib.parse.urlsplit(page).query or urllib.parse.urlsplit(page).fragment:
            raise TypeError("Geçersiz ödeme sayfası adresi")
        self._key = api_key
        self._page = page
        self._open = opener or urllib.request.build_opener(_NoRedirect).open
        self._timeout = timeout
        self._clock = clock

    def create_session(self, *, order_id: str, plan: str, amount: int, currency: str, idempotency_key: str,
                       expires_at: int | None = None) -> dict:
        bad = CheckoutUnavailable("Ödeme oturumu doğrulanamadı")
        order_id = _segment(order_id, "Teklif doğrulanamadı")
        title = f"idpass {_segment(plan, 'Teklif doğrulanamadı')}"
        _segment(idempotency_key, "Teklif doğrulanamadı")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0 \
                or not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
            raise CheckoutUnavailable("Teklif doğrulanamadı")
        if expires_at is None:
            expires_at = int((self._clock() + CHECKOUT_MAX).timestamp())
        if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= 0:
            raise CheckoutUnavailable("Teklif doğrulanamadı")
        body = {
            "items": [{"quantity": 1, "price": {
                "description": title, "name": title, "tax_mode": "external",
                "unit_price": {"amount": str(amount), "currency_code": currency},
                "product": {"name": title, "tax_category": "standard"},
            }}],
            "currency_code": currency,
            "collection_mode": "automatic",
            "custom_data": {"idpass_invoice": order_id},
            "checkout": {"url": self._page},
        }
        answer = self._call(urllib.request.Request(
            f"{PADDLE_SANDBOX_API}/transactions", data=json.dumps(body, separators=(",", ":")).encode(),
            method="POST", headers={"Authorization": f"Bearer {self._key}", "Content-Type": "application/json"},
        ))
        data = answer.get("data") if isinstance(answer, Mapping) else None
        if not isinstance(data, Mapping) or not isinstance(data.get("id"), str) \
                or not PADDLE_TRANSACTION.fullmatch(data["id"]) or data.get("status") not in ("ready", "draft"):
            raise bad
        custom = data.get("custom_data")
        if not isinstance(custom, Mapping) or custom.get("idpass_invoice") != order_id:
            raise bad
        checkout = data.get("checkout")
        url = _https(checkout.get("url")) if isinstance(checkout, Mapping) else None
        # Paddle adds the transaction to the page address: <page>?_ptxn=txn_...
        if not url or url != f"{self._page}?_ptxn={data['id']}":
            raise bad
        return {"id": data["id"], "url": url, "expires_at": _moment_text(datetime.fromtimestamp(expires_at, UTC))}

    def _call(self, request):
        try:
            response = self._open(request, timeout=self._timeout)
            status = getattr(response, "status", None)
            body = response.read(MAX_BODY_BYTES)
        except Exception:  # noqa: BLE001 - any transport failure is the same answer for the customer
            raise CheckoutUnavailable("Ödeme sağlayıcısı yanıt vermedi") from None
        if status not in (200, 201):
            raise CheckoutUnavailable("Ödeme sağlayıcısı yanıt vermedi")
        try:
            return json.loads(body)
        except ValueError:
            raise CheckoutUnavailable("Ödeme oturumu doğrulanamadı") from None
