"""ID-P350 (IP-F04): connect the paid customer path in the panel.

The organization owner approves the signed quote (overage_consent.py). Only then does this module
open a Stripe Checkout page for that quote. The Python StripeTestCheckout follows the rules of the
class with the same name in cloud/checkout.mjs and sends Stripe the same request. It refuses live keys.

One quote opens one invoice row. The invoice name comes from the organization and the quote, so a
second click returns the same payment page. Stripe also gets one idempotency key per invoice.

Stripe's signed notification marks the invoice paid once and opens the paid add-ons once. A repeated
notification writes no second charge. Only test-mode notifications are accepted. The signature is
checked with Stripe's published method on the untouched body bytes.

A cancelled add-on ends at the end of the paid period (www/idpass-cancel). The next invoice carries
no charge for it. Card data never reaches this module. Stripe's hosted page collects it.

ID-P356: Stripe opens no live account for a Turkish company. Paddle is the merchant of record and
pays the sales tax itself. PaddleTestCheckout has the same interface as StripeTestCheckout and talks to
the Paddle sandbox only. site_config "idpass_payment_provider" chooses "stripe" (default) or "paddle".
apply_paddle_event() checks Paddle's signature and keeps the payment and the refund with the same rules.

Standalone use: start_checkout(), apply_stripe_event() and apply_paddle_event() take injected objects.
Production use: the start(), stripe_webhook() and paddle_webhook() endpoints wire Frappe and site_config.
"""

from __future__ import annotations

import calendar
import hashlib
import hmac
import json
import re
import urllib.parse
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

from . import overage_consent as _consent
from . import plan as _plan

if _frappe is None:
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

INVOICE_DOCTYPE = "Idpass Invoice"
REFUND_DOCTYPE = "Idpass Refund"
# The approved price list (docs/kararlar/ip-u01-satis-kosullari.md). Prices exclude VAT.
PRICE_VERSION = "2026-12"
ADDON_DOCTYPE = "Idpass Addon Subscription"
SECRET_KEY_SETTING = "idpass_stripe_secret_key"
WEBHOOK_SECRET_SETTING = "idpass_stripe_webhook_secret"
PLAN = "monthly"
OPEN, PAID = "Open", "Paid"
ALLOWED_FIELDS = frozenset({"organization", "quote_id"})
PAID_EVENTS = frozenset({"checkout.session.completed", "checkout.session.async_payment_succeeded"})
REFUND_EVENTS = frozenset({"refund.created", "refund.updated"})
ADDONS = (("branding", "branding_cents"), ("connections", "connection_cents"))
TEST_KEY = re.compile(r"^sk_test_[A-Za-z0-9]+$")
WEBHOOK_SECRET = re.compile(r"^whsec_[A-Za-z0-9_]+$")
TEST_SESSION = re.compile(r"^cs_test_[A-Za-z0-9_]{1,200}$")
# Stripe test-mode payment, charge and refund ids carry no "test" mark. Live events are refused before.
PAYMENT_INTENT = re.compile(r"^pi_[A-Za-z0-9_]{1,200}$")
CHARGE = re.compile(r"^ch_[A-Za-z0-9_]{1,200}$")
REFUND = re.compile(r"^re_[A-Za-z0-9_]{1,200}$")
SEGMENT = re.compile(r"^[A-Za-z0-9._~-]{1,255}$")
SIGNATURE_TOLERANCE = 300
PROVIDER_SETTING = "idpass_payment_provider"
PROVIDERS = frozenset({"stripe", "paddle"})
PADDLE_KEY_SETTING = "idpass_paddle_api_key"
PADDLE_WEBHOOK_SECRET_SETTING = "idpass_paddle_webhook_secret"
PADDLE_CLIENT_TOKEN_SETTING = "idpass_paddle_client_token"
PADDLE_SANDBOX_API = "https://sandbox-api.paddle.com"
# Paddle marks sandbox keys and client tokens. A live key or token is refused.
PADDLE_SANDBOX_KEY = re.compile(r"^pdl_sdbx_apikey_[A-Za-z0-9_]{10,200}$")
PADDLE_CLIENT_TOKEN = re.compile(r"^test_[A-Za-z0-9]{10,100}$")
PADDLE_WEBHOOK_SECRET = re.compile(r"^pdl_ntfset_[A-Za-z0-9_]{10,200}$")
PADDLE_TRANSACTION = re.compile(r"^txn_[a-z0-9]{26}$")
PADDLE_ADJUSTMENT = re.compile(r"^adj_[a-z0-9]{26}$")
PADDLE_PAID_EVENTS = frozenset({"transaction.paid", "transaction.completed"})
PADDLE_PAID_STATUSES = frozenset({"paid", "completed"})
PADDLE_REFUND_EVENTS = frozenset({"adjustment.created", "adjustment.updated"})
# Stripe keeps a Checkout page open for 30 minutes at least and 24 hours at most.
CHECKOUT_MIN = timedelta(minutes=31)
CHECKOUT_MAX = timedelta(hours=24)
LOGGED = frozenset({"unknown-invoice", "session-mismatch", "amount-mismatch", "period-overlap", "late-payment",
                    "unknown-payment", "refund-mismatch", "refund-too-large"})
MAX_BODY_BYTES = 64 * 1024
INVOICE_FIELDS = ("name", "organization", "quote_id", "currency", "usage_cents", "branding_cents",
                  "connection_cents", "total_cents", "status", "checkout_session", "checkout_url",
                  "checkout_expires_at", "payment_key", "paid_at", "period_end", "opened_by",
                  "payment_intent", "refunded_cents", "price_version")
CENT_FIELDS = ("usage_cents", "branding_cents", "connection_cents", "total_cents")


class PaymentError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(PaymentError):
    pass


class NotSignedIn(PaymentError):
    pass


class PermissionDenied(PaymentError):
    pass


class NotApproved(PaymentError):
    pass


class CheckoutUnavailable(PaymentError):
    pass


LINE_KINDS = (("usage", "usage_cents"), ("branding", "branding_cents"), ("connections", "connection_cents"))


def invoice_name(organization: str, quote_id: str) -> str:
    # The same digest as an approval: one quote of one organization is one invoice.
    return _consent.consent_name(organization, quote_id)


def _moment_text(moment: datetime) -> str:
    return moment.astimezone(UTC).replace(microsecond=0).isoformat()


def _https(value: object) -> str | None:
    if not isinstance(value, str) or len(value) > 2048:
        return None
    parts = urllib.parse.urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return None
    return value


def _segment(value: object, message: str) -> str:
    if not isinstance(value, str) or not SEGMENT.fullmatch(value) or value in (".", ".."):
        raise CheckoutUnavailable(message)
    return value


def add_month(moment: datetime) -> datetime:
    """The same day and time one month later. A missing day becomes the last day of that month."""
    year, month = (moment.year + 1, 1) if moment.month == 12 else (moment.year, moment.month + 1)
    day = min(moment.day, calendar.monthrange(year, month)[1])
    return moment.replace(year=year, month=month, day=day)


def addon_lines(invoice: Mapping) -> list:
    """The paid add-ons of an invoice: [(addon, monthly cents)]. The usage line is not an add-on."""
    return [(addon, invoice[field]) for addon, field in ADDONS if invoice.get(field)]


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


def _cents(value: object) -> int | None:
    """Paddle sends amounts as strings of whole minor units, for example "7200"."""
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,14}", value):
        return int(value)
    return None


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


def _organization(body: Mapping, session, access) -> tuple[str, str]:
    try:
        user = session.current_user()
    except (NotSignedIn, _plan.NotSignedIn):
        raise NotSignedIn("Oturum açmanız gerekiyor") from None
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")
    denied = PermissionDenied("Yalnız kurum sahibi ödeme başlatabilir")
    try:
        memberships = access.member_organizations(user)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(memberships, (list, tuple)) or not all(isinstance(m, str) for m in memberships):
        raise denied
    memberships = sorted(set(memberships))
    requested = body.get("organization")
    if requested is None:
        if len(memberships) != 1:
            raise InvalidRequest("Kurumu seçin")
        organization = memberships[0]
    else:
        organization = requested
    # Checked before any quote is read. A foreign quote is never loaded.
    if organization not in memberships:
        raise denied
    try:
        owner = access.is_owner(user, organization) is True
    except BACKEND_ERRORS:
        owner = False
    if not owner:
        raise denied
    return user, organization


def _clean_invoice(row: object) -> dict:
    if not isinstance(row, Mapping) or any(field not in row for field in INVOICE_FIELDS):
        raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
    clean = {field: row[field] for field in INVOICE_FIELDS}
    for field in CENT_FIELDS:
        value = clean[field]
        if isinstance(value, str) and value.isdigit():
            value = clean[field] = int(value)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _plan.MAX_CENTS:
            raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
    if clean["status"] not in (OPEN, PAID):
        raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
    refunded = clean["refunded_cents"] or 0
    if isinstance(refunded, str) and refunded.isdigit():
        refunded = int(refunded)
    if isinstance(refunded, bool) or not isinstance(refunded, int) or not 0 <= refunded <= clean["total_cents"]:
        raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
    clean["refunded_cents"] = refunded
    return clean


def fully_refunded(row: Mapping) -> bool:
    """A paid invoice whose refunds reach its total. It no longer pays for its month."""
    return row["status"] == PAID and row["total_cents"] > 0 and row["refunded_cents"] >= row["total_cents"]


def _covers_month(row: Mapping) -> bool:
    return row["status"] == PAID and bool(row["paid_at"]) and bool(row["period_end"]) and not fully_refunded(row)


def _close_refunded(rows, entitlements, now: datetime) -> None:
    # A full refund kept before the close rule left its add-ons open. They end before a new period opens.
    for row in rows:
        if fully_refunded(row):
            entitlements.close_for_invoice(row["name"], now)


def start_checkout(body: object, *, session, access, quotes, verifier, consents, invoices, entitlements,
                   provider, clock=lambda: datetime.now(UTC)) -> dict:
    """Open the Stripe page for the owner's approved quote. A repeat returns the same page.

    consents.read(organization, quote_id) -> approval row | None
    invoices.open_once(row) -> {"created": bool, "invoice": row}
    invoices.save_session(name, session_id, url, expires_at) -> bool
    entitlements.active_period(organization, now) -> bool
    provider: StripeTestCheckout or PaddleTestCheckout
    """
    if getattr(provider, "mode", None) != "test" or not callable(getattr(provider, "create_session", None)):
        raise TypeError("Yalnız test ödeme sağlayıcısı kullanılabilir")
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    requested = body.get("organization")
    if requested is not None and (not isinstance(requested, str) or not _plan.ORGANIZATION_ID.fullmatch(requested)):
        raise InvalidRequest("Kurum numarası geçersiz")
    quote_id = body.get("quote_id")
    if not isinstance(quote_id, str) or not _plan.QUOTE_ID.fullmatch(quote_id):
        raise InvalidRequest("Teklif numarası geçersiz")

    user, organization = _organization(body, session, access)
    try:
        # Two clicks of one organization, even on two quotes, run one after the other from here.
        invoices.lock_organization(organization)
    except BACKEND_ERRORS:
        raise CheckoutUnavailable("Kurum kaydı okunamadı") from None
    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise CheckoutUnavailable("Ödeme başlatılamadı")
    name = invoice_name(organization, quote_id)

    stale = NotApproved("Önce güncel teklifi onaylayın.")
    try:
        record = quotes.latest_quote(organization)
    except BACKEND_ERRORS:
        raise _plan.QuoteUnavailable("Teklif okunamadı") from None
    if record is None:
        raise stale
    quote = _plan._verified(record, organization, verifier)
    if quote["quote_id"] != quote_id:
        raise stale

    try:
        invoice_found = invoices.read(name)
    except BACKEND_ERRORS:
        raise CheckoutUnavailable("Fatura kaydı okunamadı") from None
    if invoice_found is not None and fully_refunded(_clean_invoice(invoice_found)):
        # One quote opens one invoice. A new payment needs a new quote and so a new invoice.
        raise CheckoutUnavailable("Bu teklifin ödemesi iade edildi. Güncel teklif isteyin.")
    if invoice_found is not None and _clean_invoice(invoice_found)["status"] == PAID:
        return {"status": "paid", "organization": organization, "quote_id": quote_id}

    if not quote["issued_at"] <= now < quote["expires_at"]:
        raise stale
    try:
        approval = consents.read(organization, quote_id)
    except BACKEND_ERRORS:
        raise CheckoutUnavailable("Onay kaydı okunamadı") from None
    if not isinstance(approval, Mapping) or approval.get("total_cents") != quote["total"] \
            or approval.get("currency") != _plan.CURRENCY or approval.get("organization") != organization:
        raise stale
    if quote["total"] <= 0:
        raise CheckoutUnavailable("Ödenecek tutar yok.")
    try:
        others = [_clean_invoice(row) for row in invoices.for_organization(organization) if row.get("name") != name]
        _close_refunded(others, entitlements, now)
        busy = entitlements.active_period(organization, now) is True
        cancelled = set(entitlements.cancelled_addons(organization))
    except BACKEND_ERRORS:
        raise CheckoutUnavailable("Abonelik kaydı okunamadı") from None
    # A fully refunded invoice pays for nothing. Its month is free for a new payment.
    paid_period = any(_covers_month(row) and datetime.fromisoformat(row["period_end"]) > now for row in others)
    if paid_period or (busy and invoice_found is None):
        raise CheckoutUnavailable("Bu dönemin ödemesi alındı. Yeni ödeme dönem bitince başlar.")
    if any(row["status"] == OPEN and row["checkout_expires_at"] and datetime.fromisoformat(row["checkout_expires_at"]) > now
           for row in others):
        raise CheckoutUnavailable("Başka bir teklifin ödeme sayfası açık. Önce o ödemeyi tamamlayın.")
    # The pricing service must leave out an add-on the owner cancelled. A quote that keeps it is not paid.
    if any(addon in cancelled for addon, _ in addon_lines({field: quote["lines"][kind] for kind, field in
                                                           (("branding", "branding_cents"), ("connections", "connection_cents"))})):
        raise CheckoutUnavailable("Teklif iptal ettiğiniz bir ek hizmeti içeriyor. Güncel teklif isteyin.")
    closes = min(quote["expires_at"], now + CHECKOUT_MAX)
    if closes - now < CHECKOUT_MIN:
        raise CheckoutUnavailable("Teklifin süresi bitmek üzere. Güncel teklif isteyin.")

    row = {
        "name": name, "organization": organization, "quote_id": quote_id, "currency": _plan.CURRENCY,
        "usage_cents": quote["lines"]["usage"], "branding_cents": quote["lines"]["branding"],
        "connection_cents": quote["lines"]["connections"], "total_cents": quote["total"], "status": OPEN,
        "checkout_session": None, "checkout_url": None, "checkout_expires_at": None, "payment_key": None,
        "paid_at": None, "period_end": None, "opened_by": user, "payment_intent": None, "refunded_cents": 0,
        "price_version": PRICE_VERSION,
    }
    try:
        opened = invoices.open_once(dict(row))
    except BACKEND_ERRORS:
        raise CheckoutUnavailable("Fatura kaydı açılamadı") from None
    if not isinstance(opened, Mapping) or not isinstance(opened.get("created"), bool):
        raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
    invoice = _clean_invoice(opened.get("invoice"))
    if any(invoice[key] != row[key] for key in ("name", "organization", "quote_id", "currency", *CENT_FIELDS)):
        raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
    answer = {"organization": organization, "quote_id": quote_id}
    if invoice["status"] == PAID:
        return {"status": "paid", **answer}
    if invoice["checkout_session"] is not None:
        expires = invoice["checkout_expires_at"]
        if not isinstance(expires, str) or datetime.fromisoformat(expires) <= now:
            raise CheckoutUnavailable("Ödeme sayfasının süresi doldu. Güncel teklif isteyin.")
        url = _https(invoice["checkout_url"])
        if not url:
            raise CheckoutUnavailable("Fatura kaydı doğrulanamadı")
        return {"status": "existing", "url": url, **answer}

    made = provider.create_session(order_id=name, plan=PLAN, amount=invoice["total_cents"],
                                   currency=invoice["currency"], idempotency_key=f"idpass-checkout-{name}",
                                   expires_at=int(closes.timestamp()))
    try:
        saved = invoices.save_session(name, made["id"], made["url"], made["expires_at"])
    except BACKEND_ERRORS:
        raise CheckoutUnavailable("Ödeme oturumu kaydedilemedi") from None
    if saved is not True:
        raise CheckoutUnavailable("Ödeme oturumu kaydedilemedi")
    return {"status": "created", "url": made["url"], **answer}


def verify_stripe_signature(raw: bytes, header: str, secret: str, now_seconds: int,
                            tolerance: int = SIGNATURE_TOLERANCE) -> bool:
    """Stripe's published webhook signature check: HMAC-SHA256 of "<t>.<raw body>" with the endpoint secret."""
    if not isinstance(raw, bytes) or not isinstance(header, str) or not isinstance(secret, str):
        return False
    stamp, signatures = None, []
    for item in header.split(","):
        key, _, value = item.strip().partition("=")
        if key == "t" and re.fullmatch(r"[0-9]{1,12}", value):
            stamp = int(value)
        elif key == "v1" and re.fullmatch(r"[0-9a-f]{64}", value):
            signatures.append(value)
    if stamp is None or not signatures or abs(now_seconds - stamp) > tolerance:
        return False
    expected = hmac.new(secret.encode("utf-8"), f"{stamp}.".encode("ascii") + raw, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, given) for given in signatures)


def _result(status: str, reason: str | None = None) -> dict:
    return {"status": status} if reason is None else {"status": status, "reason": reason}


def apply_stripe_event(raw: bytes, signature: str, *, secret: str, invoices, entitlements,
                       clock=lambda: datetime.now(UTC), log=None, refunds=None) -> dict:
    """Keep one Stripe payment result as one paid invoice and one add-on right.

    invoices.read(name, for_update=True) -> row | None   holds the invoice row until the request ends
    invoices.mark_paid(name, payment_key, paid_at, period_end) -> bool   one atomic step on an open invoice
    invoices.for_organization(organization) -> [row]
    entitlements.ensure(invoice) -> list                 opens each paid add-on once
    log(reason, details)                                 keeps a paid session that matched no invoice

    The payment mark and the rights share one transaction. If a right fails, the caller answers 503,
    Frappe rolls both back and Stripe sends the notice again.
    """
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BODY_BYTES:
        return _result("rejected", "bad-request")
    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise RuntimeError("clock")
    if not verify_stripe_signature(raw, signature or "", secret, int(now.timestamp())):
        return _result("rejected", "bad-signature")
    try:
        event = json.loads(raw)
    except ValueError:
        return _result("rejected", "bad-event")
    if not isinstance(event, Mapping) or not isinstance(event.get("type"), str):
        return _result("rejected", "bad-event")
    # Live events need a separate approval. They never reach an invoice here.
    if event.get("livemode") is not False:
        return _result("rejected", "live-event")
    if event["type"] in REFUND_EVENTS:
        return _apply_refund(event, invoices=invoices, entitlements=entitlements, refunds=refunds, now=now, log=log)
    if event["type"] not in PAID_EVENTS:
        return _result("ignored")
    data = event.get("data")
    session = data.get("object") if isinstance(data, Mapping) else None
    if not isinstance(session, Mapping):
        return _result("rejected", "bad-event")
    if session.get("livemode") is not False:
        return _result("rejected", "live-event")
    if session.get("payment_status") != "paid":
        return _result("ignored")
    name, session_id = session.get("client_reference_id"), session.get("id")
    amount, currency = session.get("amount_total"), session.get("currency")
    intent = session.get("payment_intent")
    if not isinstance(name, str) or not SEGMENT.fullmatch(name) or not isinstance(session_id, str) \
            or not TEST_SESSION.fullmatch(session_id) or isinstance(amount, bool) or not isinstance(amount, int) \
            or not isinstance(currency, str) or not isinstance(intent, str) or not PAYMENT_INTENT.fullmatch(intent):
        return _result("rejected", "bad-event")

    details = {"event": event.get("id"), "session": session_id, "invoice": name, "amount": amount}
    return _keep_payment(name, session_id, amount, currency, intent, details, invoices=invoices,
                         entitlements=entitlements, now=now, log=log)


def _keep_payment(name: str, session_id: str, amount: int, currency: str, intent: str, details: dict, *,
                  invoices, entitlements, now: datetime, log, paid_moment: datetime | None = None) -> dict:
    """One verified payment of any provider becomes one paid invoice and one add-on right.

    paid_moment is when the provider took the money. Stripe closes its page itself, so Stripe sends none.
    A payment after the panel closed the page is kept for a refund and opens no right.
    """
    def kept(reason, details):
        if log is not None:
            log(reason, details)
        return _result("kept", reason)

    # A locked read waits for another copy of this notice, then sees what that copy wrote.
    found = invoices.read(name, for_update=True)
    if found is None:
        return kept("unknown-invoice", details)
    invoice = _clean_invoice(found)
    if invoice["checkout_session"] != session_id:
        return kept("session-mismatch", details)
    if invoice["total_cents"] != amount or invoice["currency"] != currency.upper():
        return kept("amount-mismatch", details)
    closes = invoice["checkout_expires_at"]
    if paid_moment is not None and invoice["status"] == OPEN and \
            (not isinstance(closes, str) or paid_moment > datetime.fromisoformat(closes)):
        return kept("late-payment", {**details, "paid_at": _moment_text(paid_moment)})

    changed = False
    if invoice["status"] == OPEN:
        changed = invoices.mark_paid(name, session_id, _moment_text(now), _moment_text(add_month(now)),
                                     payment_intent=intent) is True
    saved = _clean_invoice(invoices.read(name, for_update=True))
    if saved["status"] != PAID or saved["payment_key"] != session_id:
        return _result("kept", "not-open")
    if fully_refunded(saved):
        # A redelivered notice of a returned payment opens no right.
        return _result("duplicate")
    paid_at = datetime.fromisoformat(saved["paid_at"])
    others = [row for row in map(_clean_invoice, invoices.for_organization(saved["organization"]))
              if row["name"] != name]
    overlap = [row["name"] for row in others
               if _covers_month(row)
               and datetime.fromisoformat(row["paid_at"]) <= paid_at < datetime.fromisoformat(row["period_end"])]
    if overlap:
        # Money was taken for a month that another invoice already paid. The payment is kept for a refund.
        if log is not None:
            log("period-overlap", {**details, "paid_by": overlap})
        return _result("paid", "period-overlap")
    _close_refunded(others, entitlements, now)
    entitlements.ensure(saved)
    return _result("paid" if changed else "duplicate")


def _apply_refund(event: Mapping, *, invoices, entitlements, refunds, now: datetime, log) -> dict:
    """Keep one succeeded Stripe refund once and lower the paid balance once.

    invoices.find_by_payment_intent(payment_intent, for_update=True) -> row | None
    invoices.set_refunded(name, cents)
    refunds.record_once(row) -> {"created": bool, "refund": row}
    refunds.for_invoice(name) -> [row]
    entitlements.close_for_invoice(name, now) -> list   ends the open add-ons of the invoice at now

    A full refund ends the add-ons the invoice opened. A partial refund leaves them open.
    A repeated notice of a full refund ends what is still open, so a refund kept earlier heals.
    """
    if refunds is None:
        raise RuntimeError("refund store")
    data = event.get("data")
    refund = data.get("object") if isinstance(data, Mapping) else None
    if not isinstance(refund, Mapping):
        return _result("rejected", "bad-event")
    refund_id, amount, currency = refund.get("id"), refund.get("amount"), refund.get("currency")
    intent, charge = refund.get("payment_intent"), refund.get("charge")
    if not isinstance(refund_id, str) or not REFUND.fullmatch(refund_id) or isinstance(amount, bool) \
            or not isinstance(amount, int) or amount <= 0 or not isinstance(currency, str) \
            or not isinstance(intent, str) or not PAYMENT_INTENT.fullmatch(intent) \
            or (charge is not None and (not isinstance(charge, str) or not CHARGE.fullmatch(charge))):
        return _result("rejected", "bad-event")
    if refund.get("status") != "succeeded":
        return _result("ignored")
    details = {"event": event.get("id"), "refund": refund_id, "payment_intent": intent, "amount": amount}
    return _keep_refund(refund_id, amount, currency, intent, charge, details, invoices=invoices,
                        entitlements=entitlements, refunds=refunds, now=now, log=log)


def _keep_refund(refund_id: str, amount: int, currency: str, intent: str, charge, details: dict, *,
                 invoices, entitlements, refunds, now: datetime, log) -> dict:
    """One verified refund of any provider is kept once and lowers the paid balance once."""
    def kept(reason):
        if log is not None:
            log(reason, details)
        return _result("kept", reason)

    found = invoices.find_by_payment_intent(intent, for_update=True)
    if found is None:
        return kept("unknown-payment")
    invoice = _clean_invoice(found)
    if invoice["status"] != PAID or invoice["currency"] != currency.upper():
        return kept("refund-mismatch")
    # The invoice row comes from a locking read, so its refunded total holds every committed refund.
    # The refund rows below are a plain read and may miss a refund another request just committed.
    refunded = invoice["refunded_cents"]
    if any(row["name"] == refund_id for row in refunds.for_invoice(invoice["name"])):
        _close_if_refunded(invoice, refunded, entitlements, now)
        return _result("duplicate")
    if refunded + amount > invoice["total_cents"]:
        return kept("refund-too-large")
    result = refunds.record_once({
        "name": refund_id, "invoice": invoice["name"], "organization": invoice["organization"],
        "amount_cents": amount, "currency": invoice["currency"], "payment_intent": intent, "charge": charge,
        "refunded_at": _moment_text(now),
    })
    if not isinstance(result, Mapping) or result.get("created") is not True:
        return _result("duplicate")
    invoices.set_refunded(invoice["name"], refunded + amount)
    _close_if_refunded(invoice, refunded + amount, entitlements, now)
    return _result("refunded")


def _close_if_refunded(invoice: Mapping, refunded: int, entitlements, now: datetime) -> None:
    # The refund and the closed rights share one transaction. If closing fails, Frappe rolls both back.
    if refunded >= invoice["total_cents"]:
        entitlements.close_for_invoice(invoice["name"], now)


def verify_paddle_signature(raw: bytes, header: str, secret: str, now_seconds: int,
                            tolerance: int = SIGNATURE_TOLERANCE) -> bool:
    """Paddle's published check: HMAC-SHA256 of "<ts>:<raw body>" with the notification secret.

    The Paddle-Signature header reads "ts=<seconds>;h1=<hex>". A secret rotation sends two h1 values.
    """
    if not isinstance(raw, bytes) or not isinstance(header, str) or not isinstance(secret, str):
        return False
    stamp, signatures = None, []
    for item in header.split(";"):
        key, _, value = item.strip().partition("=")
        if key == "ts" and re.fullmatch(r"[0-9]{1,12}", value):
            stamp = int(value)
        elif key == "h1" and re.fullmatch(r"[0-9a-f]{64}", value):
            signatures.append(value)
    if stamp is None or not signatures or abs(now_seconds - stamp) > tolerance:
        return False
    expected = hmac.new(secret.encode("utf-8"), f"{stamp}:".encode("ascii") + raw, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, given) for given in signatures)


def apply_paddle_event(raw: bytes, signature: str, *, secret: str, invoices, entitlements,
                       clock=lambda: datetime.now(UTC), log=None, refunds=None) -> dict:
    """Keep one Paddle payment as one paid invoice and one add-on right. Keep one Paddle refund once.

    The same stores as apply_stripe_event(). The transaction id is the session id and the payment id.
    The approved price excludes tax. Paddle adds the tax, so the amount check uses the subtotal
    after discount. The tax belongs to Paddle as the merchant of record.
    Only transactions this panel created match an invoice. A transaction of another Paddle account or
    environment finds no invoice with its id and is logged. Live and sandbox secrets look the same, so
    this match, not the secret, keeps live money away from sandbox invoices.
    Paddle has no page expiry. A payment after the panel's checkout_expires_at opens no right and is logged.
    """
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_BODY_BYTES:
        return _result("rejected", "bad-request")
    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise RuntimeError("clock")
    if not verify_paddle_signature(raw, signature or "", secret, int(now.timestamp())):
        return _result("rejected", "bad-signature")
    try:
        event = json.loads(raw)
    except ValueError:
        return _result("rejected", "bad-event")
    if not isinstance(event, Mapping) or not isinstance(event.get("event_type"), str):
        return _result("rejected", "bad-event")
    kind = event["event_type"]
    if kind not in PADDLE_PAID_EVENTS and kind not in PADDLE_REFUND_EVENTS:
        return _result("ignored")
    data = event.get("data")
    if not isinstance(data, Mapping):
        return _result("rejected", "bad-event")
    if kind in PADDLE_REFUND_EVENTS:
        return _apply_paddle_refund(event, data, invoices=invoices, entitlements=entitlements, refunds=refunds,
                                    now=now, log=log)
    if data.get("status") not in PADDLE_PAID_STATUSES:
        return _result("ignored")
    transaction, currency = data.get("id"), data.get("currency_code")
    custom = data.get("custom_data")
    name = custom.get("idpass_invoice") if isinstance(custom, Mapping) else None
    details_block = data.get("details")
    totals = details_block.get("totals") if isinstance(details_block, Mapping) else None
    subtotal = _cents(totals.get("subtotal")) if isinstance(totals, Mapping) else None
    discount = _cents(totals.get("discount", "0")) if isinstance(totals, Mapping) else None
    if not isinstance(transaction, str) or not PADDLE_TRANSACTION.fullmatch(transaction) \
            or not isinstance(name, str) or not SEGMENT.fullmatch(name) or not isinstance(currency, str) \
            or subtotal is None or discount is None or discount > subtotal:
        return _result("rejected", "bad-event")
    try:
        # Paddle keeps occurred_at on every retry of the same notice. It is the moment of the payment.
        occurred = datetime.fromisoformat(event.get("occurred_at"))
    except (TypeError, ValueError):
        return _result("rejected", "bad-event")
    if occurred.tzinfo is None:
        return _result("rejected", "bad-event")
    details = {"event": event.get("event_id"), "session": transaction, "invoice": name, "amount": subtotal - discount}
    return _keep_payment(name, transaction, subtotal - discount, currency, transaction, details, invoices=invoices,
                         entitlements=entitlements, now=now, log=log, paid_moment=occurred)


def _apply_paddle_refund(event: Mapping, data: Mapping, *, invoices, entitlements, refunds, now: datetime,
                         log) -> dict:
    """A Paddle refund is an adjustment with action "refund". Paddle approves it before money moves."""
    if refunds is None:
        raise RuntimeError("refund store")
    # Credits, chargebacks and refunds that wait for approval move no money back here. Paddle gets 200.
    if data.get("action") != "refund" or data.get("status") != "approved":
        return _result("ignored")
    refund_id, transaction, currency = data.get("id"), data.get("transaction_id"), data.get("currency_code")
    totals = data.get("totals")
    amount = _cents(totals.get("subtotal")) if isinstance(totals, Mapping) else None
    if not isinstance(refund_id, str) or not PADDLE_ADJUSTMENT.fullmatch(refund_id) \
            or not isinstance(transaction, str) or not PADDLE_TRANSACTION.fullmatch(transaction) \
            or not isinstance(currency, str) or not amount:
        return _result("rejected", "bad-event")
    details = {"event": event.get("event_id"), "refund": refund_id, "payment_intent": transaction, "amount": amount}
    return _keep_refund(refund_id, amount, currency, transaction, None, details, invoices=invoices,
                        entitlements=entitlements, refunds=refunds, now=now, log=log)


def reconcile_payment(invoice: Mapping, payment: Mapping) -> dict:
    """Compare the panel's paid invoice with Stripe's payment, charge and balance transaction."""
    row = _clean_invoice(invoice)
    problems = []
    charge = payment.get("latest_charge") if isinstance(payment, Mapping) else None
    charge = charge if isinstance(charge, Mapping) else {}
    balance = charge.get("balance_transaction")
    balance = balance if isinstance(balance, Mapping) else {}
    currency = row["currency"].lower()
    if row["status"] != PAID:
        problems.append("invoice-not-paid")
    if payment.get("id") != row["payment_intent"]:
        problems.append("payment-intent")
    if payment.get("status") != "succeeded" or payment.get("amount_received") != row["total_cents"] \
            or payment.get("currency") != currency:
        problems.append("payment")
    if charge.get("paid") is not True or charge.get("amount") != row["total_cents"] or charge.get("currency") != currency:
        problems.append("charge")
    if balance.get("type") != "charge" or balance.get("amount") != row["total_cents"] or balance.get("currency") != currency:
        problems.append("balance-transaction")
    if charge.get("amount_refunded", 0) != row["refunded_cents"]:
        problems.append("refunded")
    return {"status": "mismatch" if problems else "match", "invoice": row["name"],
            "payment_intent": payment.get("id"), "charge": charge.get("id"), "balance_transaction": balance.get("id"),
            "amount": row["total_cents"], "currency": row["currency"], "refunded": row["refunded_cents"],
            "problems": problems}


def sales_document(body: object, *, session, access, invoices, organizations, refunds) -> dict:
    """The sales record of one paid invoice, for a billing member of its own organization only.

    A missing, unpaid or foreign invoice gets the same answer, so nobody learns another invoice exists.
    """
    if not isinstance(body, Mapping) or set(body) != {"invoice"}:
        raise InvalidRequest("İstek geçersiz")
    name = body["invoice"]
    denied = PermissionDenied("Bu belgeyi açamazsınız.")
    if not isinstance(name, str) or not re.fullmatch(r"[0-9a-f]{64}", name):
        raise denied
    try:
        user = session.current_user()
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum açmanız gerekiyor")
    try:
        found = invoices.read(name)
    except BACKEND_ERRORS:
        raise denied from None
    if found is None:
        raise denied
    invoice = _clean_invoice(found)
    try:
        allowed = invoice["organization"] in access.member_organizations(user) \
            and access.can_view_billing(user, invoice["organization"]) is True
    except BACKEND_ERRORS:
        allowed = False
    if not allowed or invoice["status"] != PAID:
        raise denied
    movements = [{"kind": "payment", "amount": _plan.money(invoice["total_cents"]), "at": invoice["paid_at"]}]
    for row in sorted(refunds.for_invoice(name), key=lambda item: (item["refunded_at"], item["name"])):
        movements.append({"kind": "refund", "amount": _plan.money(row["amount_cents"]), "at": row["refunded_at"],
                          "refund": row["name"]})
    return {
        "number": "IDP-" + name[:12].upper(),
        "invoice": name,
        "buyer": {"organization": invoice["organization"], "name": organizations.display_name(invoice["organization"])},
        "lines": [{"kind": kind, "amount": _plan.money(invoice[field])} for kind, field in LINE_KINDS],
        "total": _plan.money(invoice["total_cents"]),
        "currency": invoice["currency"],
        "tax": "vat-excluded",
        "price_version": invoice["price_version"] or PRICE_VERSION,
        "quote_id": invoice["quote_id"],
        "paid_at": invoice["paid_at"],
        # A fully refunded invoice pays for no period.
        "period_end": None if fully_refunded(invoice) else invoice["period_end"],
        "refunded": _plan.money(invoice["refunded_cents"]),
        "balance": _plan.money(invoice["total_cents"] - invoice["refunded_cents"]),
        "movements": movements,
    }


def handle_webhook(raw: bytes, signature: str, *, secret: str, invoices, entitlements,
                   clock=lambda: datetime.now(UTC), log=None, refunds=None) -> tuple[int, dict]:
    """HTTP answer for Stripe: 400 for an untrusted call, 503 to ask for a retry, otherwise 200."""
    try:
        result = apply_stripe_event(raw, signature, secret=secret, invoices=invoices, entitlements=entitlements,
                                    clock=clock, log=log, refunds=refunds)
    except (PaymentError, *BACKEND_ERRORS):
        return 503, _result("retry")
    return (400 if result["status"] == "rejected" else 200), result


def paddle_checkout_page(body: object, *, session, access, invoices, client_token: str, success_url: str,
                         cancel_url: str, clock=lambda: datetime.now(UTC)) -> dict:
    """What /idpass-pay needs to open Paddle's card form for one open invoice.

    Only the owner of the invoice's organization gets it. A missing, paid or foreign transaction gets
    the same refusal, so nobody learns another transaction exists. The client token is Paddle's public
    sandbox token. It cannot take money or read data.
    """
    if not isinstance(body, Mapping) or set(body) - {"_ptxn"}:
        raise InvalidRequest("İstek geçersiz")
    denied = PermissionDenied("Bu ödeme sayfasını açamazsınız.")
    transaction = body.get("_ptxn")
    if not isinstance(transaction, str) or not PADDLE_TRANSACTION.fullmatch(transaction):
        raise denied
    if not isinstance(client_token, str) or not PADDLE_CLIENT_TOKEN.fullmatch(client_token):
        raise CheckoutUnavailable("Ödeme ayarı eksik")
    success, cancel = _https(success_url), _https(cancel_url)
    if not success or not cancel:
        raise CheckoutUnavailable("Ödeme ayarı eksik")
    try:
        user = session.current_user()
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum açmanız gerekiyor")
    try:
        found = invoices.find_by_checkout_session(transaction)
    except BACKEND_ERRORS:
        raise denied from None
    if found is None:
        raise denied
    invoice = _clean_invoice(found)
    try:
        owner = access.is_owner(user, invoice["organization"]) is True
    except BACKEND_ERRORS:
        owner = False
    if not owner or invoice["status"] != OPEN or invoice["checkout_session"] != transaction:
        raise denied
    closes = invoice["checkout_expires_at"]
    if not isinstance(closes, str) or datetime.fromisoformat(closes) <= clock():
        raise CheckoutUnavailable("Ödeme sayfasının süresi doldu. Güncel teklif isteyin.")
    return {"environment": "sandbox", "token": client_token, "transaction": transaction,
            "success_url": success, "cancel_url": cancel}


def handle_paddle_webhook(raw: bytes, signature: str, *, secret: str, invoices, entitlements,
                          clock=lambda: datetime.now(UTC), log=None, refunds=None) -> tuple[int, dict]:
    """HTTP answer for Paddle: 400 for an untrusted call, 503 to ask for a retry, otherwise 200."""
    try:
        result = apply_paddle_event(raw, signature, secret=secret, invoices=invoices, entitlements=entitlements,
                                    clock=clock, log=log, refunds=refunds)
    except (PaymentError, *BACKEND_ERRORS):
        return 503, _result("retry")
    return (400 if result["status"] == "rejected" else 200), result


def payment_state(quote: Mapping, *, user: str, is_owner: bool, consent, invoice, now: datetime) -> dict:
    """What the quote page offers: approve, pay, waiting, expired, paid, refunded or owner-only."""
    if invoice is not None:
        row = _clean_invoice(invoice)
        if fully_refunded(row):
            return {"status": "refunded", "invoice": row["name"]}
        if row["status"] == PAID:
            return {"status": "paid", "invoice": row["name"], "total": _plan.money(row["total_cents"]),
                    "currency": row["currency"], "paid_at": row["paid_at"], "period_end": row["period_end"]}
    if not isinstance(quote, Mapping) or quote.get("status") != "valid":
        return {"status": "unavailable"}
    if not is_owner:
        return {"status": "owner-only"}
    if not isinstance(consent, Mapping) or consent.get("quote_id") != quote.get("quote_id") \
            or _plan.money(consent.get("total_cents", -1)) != quote.get("total"):
        return {"status": "approve"}
    if invoice is not None and _clean_invoice(invoice)["checkout_session"] is not None:
        closes = invoice.get("checkout_expires_at")
        if not isinstance(closes, str) or datetime.fromisoformat(closes) <= now:
            return {"status": "expired"}
        return {"status": "waiting"}
    return {"status": "pay"}


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeConsents:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def read(self, organization: str, quote_id: str):
        name = _consent.consent_name(organization, quote_id)
        if not self._frappe.db.exists(_consent.CONSENT_DOCTYPE, name):
            return None
        return _consent.FrappeConsentStore(self._frappe)._read(name)


class FrappeInvoices:
    """Invoice rows are written only here. The DocType grants no write right to anyone."""

    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def read(self, name: str, *, for_update: bool = False):
        row = self._frappe.db.get_value(INVOICE_DOCTYPE, name, list(INVOICE_FIELDS), as_dict=True,
                                        for_update=for_update)
        return dict(row) if row else None

    def lock_organization(self, organization: str) -> None:
        if not self._frappe.db.get_value(_plan.ORGANIZATION_DOCTYPE, organization, "name", for_update=True):
            raise LookupError("organization")

    def for_organization(self, organization: str) -> list:
        rows = self._frappe.get_all(INVOICE_DOCTYPE, filters={"organization": organization},
                                    fields=list(INVOICE_FIELDS), limit_page_length=0)
        return [dict(row) for row in rows]

    def open_once(self, row: dict) -> dict:
        f = self._frappe
        values = {key: value for key, value in row.items() if key != "name" and value is not None}
        doc = f.get_doc({"doctype": INVOICE_DOCTYPE, **values})
        doc.name = row["name"]
        try:
            # The primary key holds a second request until the first one ends.
            doc.insert(ignore_permissions=True)
        except f.DuplicateEntryError:
            return {"created": False, "invoice": self.read(row["name"], for_update=True)}
        return {"created": True, "invoice": self.read(row["name"], for_update=True)}

    def save_session(self, name, session_id, url, expires_at) -> bool:
        row = self.read(name, for_update=True)
        if not row or row["checkout_session"]:
            return False
        self._frappe.db.set_value(INVOICE_DOCTYPE, name, {
            "checkout_session": session_id, "checkout_url": url, "checkout_expires_at": expires_at,
        })
        return True

    def mark_paid(self, name, payment_key, paid_at, period_end, payment_intent=None) -> bool:
        row = self.read(name, for_update=True)
        if not row or row["status"] != OPEN:
            return False
        self._frappe.db.set_value(INVOICE_DOCTYPE, name, {
            "status": PAID, "payment_key": payment_key, "paid_at": paid_at, "period_end": period_end,
            "payment_intent": payment_intent,
        })
        return True

    def find_by_checkout_session(self, session_id: str):
        name = self._frappe.db.get_value(INVOICE_DOCTYPE, {"checkout_session": session_id}, "name")
        return self.read(name) if name else None

    def find_by_payment_intent(self, payment_intent: str, *, for_update: bool = False):
        name = self._frappe.db.get_value(INVOICE_DOCTYPE, {"payment_intent": payment_intent}, "name")
        return self.read(name, for_update=for_update) if name else None

    def set_refunded(self, name: str, cents: int) -> None:
        self._frappe.db.set_value(INVOICE_DOCTYPE, name, "refunded_cents", cents)



class FrappeEntitlements:
    """Paid add-ons become Idpass Addon Subscription rows.

    The DocType names rows by hash, so the unique entitlement_key "<invoice>-<addon>" keeps one row.
    """

    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def active_period(self, organization: str, now: datetime) -> bool:
        rows = self._frappe.get_all(ADDON_DOCTYPE, filters={"organization": organization}, fields=["period_end"])
        return any(datetime.fromisoformat(row.period_end) > now for row in rows)

    def cancelled_addons(self, organization: str) -> set:
        """Add-ons whose latest row carries a cancellation."""
        rows = self._frappe.get_all(ADDON_DOCTYPE, filters={"organization": organization},
                                    fields=["addon", "period_end", "cancel_at"])
        latest = {}
        for row in rows:
            if row.addon not in latest or datetime.fromisoformat(row.period_end) > datetime.fromisoformat(latest[row.addon].period_end):
                latest[row.addon] = row
        return {addon for addon, row in latest.items() if row.cancel_at}

    def close_for_invoice(self, invoice: str, now: datetime) -> list:
        """End the add-ons a fully refunded invoice opened. The right ends at the refund moment.

        The period end moves to the refund moment. A refund is not the owner's cancellation, so cancel_at stays.
        """
        f = self._frappe
        end = _moment_text(now)
        closed = []
        for name in sorted(f.get_all(ADDON_DOCTYPE, filters={"invoice": invoice}, pluck="name")):
            current = f.db.get_value(ADDON_DOCTYPE, name, "period_end", for_update=True)
            if current and datetime.fromisoformat(current) > now:
                f.db.set_value(ADDON_DOCTYPE, name, "period_end", end)
                closed.append(name)
        return closed

    def ensure(self, invoice: Mapping) -> list:
        f = self._frappe
        # Frappe raises UniqueValidationError for a unique field and DuplicateEntryError for the name.
        duplicate = (f.DuplicateEntryError, getattr(f, "UniqueValidationError", f.DuplicateEntryError))
        created = []
        for addon, monthly in addon_lines(invoice):
            key = f"{invoice['name']}-{addon}"
            if f.db.exists(ADDON_DOCTYPE, {"entitlement_key": key}):
                continue
            doc = f.get_doc({"doctype": ADDON_DOCTYPE, "organization": invoice["organization"], "addon": addon,
                             "monthly": monthly, "period_end": invoice["period_end"], "invoice": invoice["name"],
                             "entitlement_key": key})
            try:
                doc.insert(ignore_permissions=True)
            except duplicate:
                continue
            created.append(key)
        return created


REFUND_FIELDS = ("name", "invoice", "organization", "amount_cents", "currency", "payment_intent", "charge",
                 "refunded_at")


class FrappeRefunds:
    """Refund rows are named by Stripe's refund id. The primary key keeps one row per refund."""

    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def for_invoice(self, invoice: str) -> list:
        rows = self._frappe.get_all(REFUND_DOCTYPE, filters={"invoice": invoice}, fields=list(REFUND_FIELDS),
                                    limit_page_length=0)
        return [dict(row) for row in rows]

    def record_once(self, row: dict) -> dict:
        f = self._frappe
        doc = f.get_doc({"doctype": REFUND_DOCTYPE, **{k: v for k, v in row.items() if k != "name" and v is not None}})
        doc.name = row["name"]
        try:
            doc.insert(ignore_permissions=True)
        except f.DuplicateEntryError:
            return {"created": False, "refund": row}
        return {"created": True, "refund": row}


class FrappeOrganizations:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def display_name(self, organization: str) -> str:
        return self._frappe.db.get_value(_plan.ORGANIZATION_DOCTYPE, organization, "organization_name") or organization


def _setting(f, key: str, pattern) -> str:
    value = f.conf.get(key)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise CheckoutUnavailable("Ödeme ayarı eksik")
    return value


def provider_setting(frappe_module=None) -> str:
    """The configured payment provider. Without a setting the panel keeps Stripe."""
    f = _require_frappe(frappe_module)
    value = f.conf.get(PROVIDER_SETTING) or "stripe"
    if value not in PROVIDERS:
        raise CheckoutUnavailable("Ödeme ayarı eksik")
    return value


def stripe_from_frappe(frappe_module=None) -> StripeTestCheckout:
    f = _require_frappe(frappe_module)
    base = f.utils.get_url("/idpass-quote")
    return StripeTestCheckout(secret_key=_setting(f, SECRET_KEY_SETTING, TEST_KEY),
                              success_url=f"{base}?payment=done", cancel_url=f"{base}?payment=cancelled")


def provider_from_frappe(frappe_module=None):
    """StripeTestCheckout or PaddleTestCheckout, chosen by site_config idpass_payment_provider."""
    f = _require_frappe(frappe_module)
    if provider_setting(f) == "paddle":
        return PaddleTestCheckout(api_key=_setting(f, PADDLE_KEY_SETTING, PADDLE_SANDBOX_KEY),
                                  checkout_url=f.utils.get_url("/idpass-pay"))
    return stripe_from_frappe(f)


def _post(fn=None, *, allow_guest=False, per_minute=None):
    def wrap(fn):
        if _frappe is None:
            return fn
        if per_minute is not None:
            from frappe.rate_limiter import rate_limit

            fn = rate_limit(limit=per_minute, seconds=60)(fn)
        return _frappe.whitelist(methods=["POST"], allow_guest=allow_guest)(fn)

    return wrap(fn) if fn is not None else wrap


@_post
def start(**body):
    """Frappe endpoint: idpass_cloud.payments.start"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return start_checkout(
            body, session=_plan.FrappeSessionUser(), access=_consent.FrappeOwnerAccess(),
            quotes=_plan.FrappeQuoteStore(), verifier=_plan.verifier_from_frappe(), consents=FrappeConsents(),
            invoices=FrappeInvoices(), entitlements=FrappeEntitlements(), provider=provider_from_frappe(),
        )
    except (NotSignedIn, PermissionDenied, _plan.NotSignedIn, _plan.PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except (PaymentError, _plan.PlanError) as error:
        f.throw(str(error), f.ValidationError)
    except (TypeError, ValueError):
        f.throw("Ödeme başlatılamadı", f.ValidationError)


def _log(f, provider="Stripe"):
    def log(reason, details):
        # Kept for a refund or a manual match. No card data is in the details.
        f.log_error(title=f"idpass {provider} {reason}", message=json.dumps(details, sort_keys=True))

    return log


# Stripe sends from a few addresses. The limit counts per address and stops a flood of guest calls.
@_post(allow_guest=True, per_minute=300)
def stripe_webhook(**_parsed):
    """Frappe endpoint: idpass_cloud.payments.stripe_webhook. Stripe calls it without a session."""
    f = _require_frappe(None)
    # Frappe keeps the untouched body after it parses the JSON into form_dict.
    raw = f.request.get_data(cache=True)
    try:
        secret = _setting(f, WEBHOOK_SECRET_SETTING, WEBHOOK_SECRET)
    except CheckoutUnavailable:
        code, body = 503, _result("retry")
    else:
        code, body = handle_webhook(raw, f.get_request_header("Stripe-Signature") or "", secret=secret,
                                    invoices=FrappeInvoices(f), entitlements=FrappeEntitlements(f), log=_log(f),
                                    refunds=FrappeRefunds(f))
    if code != 200:
        f.db.rollback()
    f.local.response["http_status_code"] = code
    return body


# Paddle sends from a few published addresses. The same per-address limit as Stripe.
@_post(allow_guest=True, per_minute=300)
def paddle_webhook(**_parsed):
    """Frappe endpoint: idpass_cloud.payments.paddle_webhook. Paddle calls it without a session."""
    f = _require_frappe(None)
    raw = f.request.get_data(cache=True)
    try:
        secret = _setting(f, PADDLE_WEBHOOK_SECRET_SETTING, PADDLE_WEBHOOK_SECRET)
    except CheckoutUnavailable:
        code, body = 503, _result("retry")
    else:
        code, body = handle_paddle_webhook(raw, f.get_request_header("Paddle-Signature") or "", secret=secret,
                                           invoices=FrappeInvoices(f), entitlements=FrappeEntitlements(f),
                                           log=_log(f, "Paddle"), refunds=FrappeRefunds(f))
    if code != 200:
        f.db.rollback()
    f.local.response["http_status_code"] = code
    return body


@_post
def reconcile(invoice=None, **_ignored):
    """Frappe endpoint: idpass_cloud.payments.reconcile. A System Manager compares one invoice with Stripe."""
    f = _require_frappe(None)
    if "System Manager" not in f.get_roles():
        f.throw("Bu işlem için yetkiniz yok", f.PermissionError)
    row = FrappeInvoices(f).read(invoice) if isinstance(invoice, str) and re.fullmatch(r"[0-9a-f]{64}", invoice) else None
    if row is None or not row.get("payment_intent"):
        f.throw("Ödenmiş fatura bulunamadı", f.ValidationError)
    if not PAYMENT_INTENT.fullmatch(row["payment_intent"]):
        # Paddle sends its own payout report. This comparison reads Stripe's records only.
        f.throw("Bu fatura Stripe ile ödenmedi", f.ValidationError)
    try:
        return reconcile_payment(row, stripe_from_frappe(f).payment_view(row["payment_intent"]))
    except PaymentError as error:
        f.throw(str(error), f.ValidationError)
