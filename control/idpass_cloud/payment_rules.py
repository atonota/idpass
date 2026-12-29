"""Shared payment rules: settings, errors, invoice checks and dates. Split from payments.py (ID-P359)."""

from __future__ import annotations

import calendar
import re
import urllib.parse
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
REFUND_FAILURE_DOCTYPE = "Idpass Refund Failure"
# The approved price list (docs/kararlar/ip-u01-satis-kosullari.md). Prices exclude VAT.
PRICE_VERSION = "2026-12"
ADDON_DOCTYPE = "Idpass Addon Subscription"
SECRET_KEY_SETTING = "idpass_stripe_secret_key"
WEBHOOK_SECRET_SETTING = "idpass_stripe_webhook_secret"
PLAN = "monthly"
OPEN, PAID = "Open", "Paid"
ALLOWED_FIELDS = frozenset({"organization", "quote_id"})
PAID_EVENTS = frozenset({"checkout.session.completed", "checkout.session.async_payment_succeeded"})
REFUND_EVENTS = frozenset({"refund.created", "refund.updated", "refund.failed"})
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
                    "unknown-payment", "refund-mismatch", "refund-too-large",
                    "refund-failed", "refund-canceled", "refund-reversed", "refund-tax-unknown"})
MAX_BODY_BYTES = 64 * 1024
INVOICE_FIELDS = ("name", "organization", "quote_id", "currency", "usage_cents", "branding_cents",
                  "connection_cents", "total_cents", "status", "checkout_session", "checkout_url",
                  "checkout_expires_at", "payment_key", "paid_at", "period_end", "opened_by",
                  "payment_intent", "refunded_cents", "price_version", "month_released_at")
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
    """A paid invoice whose refunds reach its total. It no longer pays for its month.

    A refund that fails later lowers the refunded total again. month_released_at keeps the month free then.
    """
    return row["status"] == PAID and row["total_cents"] > 0 \
        and (bool(row["month_released_at"]) or row["refunded_cents"] >= row["total_cents"])


def refund_owed(row: Mapping) -> bool:
    """The invoice was given back, but a part of the money has not reached the customer."""
    return fully_refunded(row) and row["refunded_cents"] < row["total_cents"]


def owed_cents(row: Mapping, failures, refunds) -> tuple[int, int | None]:
    """(debt with tax, the tax in it) of the open failed refunds of the invoice. refunds: its kept refunds.

    The invoice and its refunded total exclude tax. The seller never owes more than the money it still
    holds. A newer refund and money sent by hand take away the tax that their own records say.
    tax None: a newer refund did not say its tax, or many records hide whose tax came back. A person decides.
    The debt is then its known part, without any tax.
    """
    still_open = [item for item in failures if not item["settled_at"]]
    if not still_open:
        return 0, 0
    held = max(0, row["total_cents"] - row["refunded_cents"])
    failed = sum(item["amount_cents"] for item in still_open)
    owed = min(held, failed)
    newer = _newer(refunds, failures, min(item["created_at"] for item in still_open))
    alone = [refund_tax(item) for item in newer if not item["amount_cents"]]
    if any(item["tax_cents"] for item in still_open) and (
            None in alone or owed < failed and None in map(refund_tax, newer)):
        return owed, None
    if len(failures) > 1 and (alone or any(not item["amount_cents"] for item in failures)):
        return owed, None
    left = max(0, _tax_of(owed, still_open) - sum(tax or 0 for tax in alone))
    if owed == failed:
        return owed + left, left
    # The same money may have failed twice, so every record of the invoice counts, not only the open ones.
    paid = [(item["amount_cents"], refund_tax(item) or 0) for item in newer]
    paid += [(item["settled_cents"], item["settled_tax_cents"]) for item in failures if item["settled_at"]]
    if paid and not _one_rate(failures):
        return owed, None
    before = held + sum(cents for cents, _tax in paid)
    missing = _tax_of(before, failures) - sum(tax for _cents, tax in paid)
    if before > sum(item["amount_cents"] for item in failures):
        # One of the refunds paid for something else. Its tax lowers no debt.
        missing = max(missing, left)
    if abs(missing - left) > len(paid):  # Each record rounds its own tax to a cent.
        left = max(0, missing)
    return owed + left, left


def _one_rate(failures) -> bool:
    """True if every failed refund has the same tax rate. Each tax may miss one cent."""
    return all(abs(a["tax_cents"] * b["amount_cents"] - b["tax_cents"] * a["amount_cents"])
               <= a["amount_cents"] + b["amount_cents"] for a in failures for b in failures)


def _tax_of(cents: int, failures) -> int:
    """Tax in this much of the failed refunds. The one with the highest rate counts first, so no tax gets lost."""
    tax = 0
    for item in sorted(failures, key=lambda item: (-item["tax_cents"] / (item["amount_cents"] or 1), item["name"])):
        part = min(cents, item["amount_cents"])
        tax += (2 * part * item["tax_cents"] + item["amount_cents"]) // (2 * item["amount_cents"]) \
            if item["amount_cents"] else item["tax_cents"]
        cents -= part
    return tax


def _newer(refunds, failures, moment: str) -> list:
    """Refunds made after moment that did not fail."""
    failed = {item["name"] for item in failures}
    return [row for row in refunds if row["name"] not in failed and (row["created_at"] or row["refunded_at"]) > moment]


def refund_tax(row: Mapping) -> int | None:
    """Tax that went back with a kept refund. None: Paddle's notice did not say it. Stripe adds no tax here."""
    if row["tax_known"]:
        return row["tax_cents"]
    return None if PADDLE_ADJUSTMENT.fullmatch(row["name"]) else 0


def settled_parts(sent: int, sent_tax: int | None, failure: Mapping, invoice: Mapping, refunds,
                  failures) -> tuple[int, int]:
    """(part without tax, tax) of the money a person sent for one failed refund. Neither part is guessed.

    The rest of the debt must show in another record: a newer refund, another open debt or money recorded
    with another debt. Every record rounds its own tax to a cent, so the tax may miss one cent for each.
    A newer refund with an unknown tax leaves the tax to the person.
    """
    amount, tax = failure["amount_cents"], failure["tax_cents"]
    if sent > amount + tax:
        raise InvalidRequest("Gönderilen tutar borçtan büyük olamaz.")
    if sent_tax is None:
        if sent not in (0, amount + tax) and tax:
            raise InvalidRequest("Borcun bir kısmını gönderdiniz. İçindeki vergiyi sent_tax_cents alanına yazın.")
        sent_tax = tax if sent else 0
    part = sent - sent_tax
    if part < 0 or part > amount or sent_tax > tax:
        raise InvalidRequest("Gönderilen tutarın vergisi borçla uyuşmuyor.")
    if invoice["refunded_cents"] + part > invoice["total_cents"]:
        raise InvalidRequest("Bu paranın bir kısmı müşteriye daha önce döndü. Yalnız ayrıca gönderdiğiniz tutarı yazın.")
    carried = [(row["amount_cents"], refund_tax(row)) for row in _newer(refunds, failures, failure["created_at"])]
    carried += [(row["settled_cents"], row["settled_tax_cents"]) if row["settled_at"]
                else (row["amount_cents"], row["tax_cents"]) for row in failures if row["name"] != failure["name"]]
    taxes = [cents for _part, cents in carried]
    if amount - part > sum(cents for cents, _tax in carried) \
            or None not in taxes and tax - sent_tax > sum(taxes) + len(taxes):
        raise InvalidRequest("Borcun tamamı ödenmemiş görünüyor. Kalan tutarı ödeyin.")
    return part, sent_tax


def refund_totals(total: int, rows, failures) -> tuple[int, bool]:
    """(money that reached the customer, whether the refunds ever reached the total).

    Both come from all rows and the provider's own times, not from the order in which notices arrive.
    """
    failed = {item["name"]: item for item in failures}
    steps = []
    for row in rows:
        made = row["created_at"] or row["refunded_at"]
        failure = failed.get(row["name"])
        if failure is not None:
            # A late success notice without a usable time must not count after its own failure.
            made = min(made, failure["created_at"])
            steps.append((max(made, failure["failed_at"]), 1, -row["amount_cents"]))
        steps.append((made, 0, row["amount_cents"]))
    steps += [(item["settled_at"], 0, item["settled_cents"]) for item in failures if item["settled_at"]]
    running, reached = 0, False
    for _at, _order, amount in sorted(steps):
        running += amount
        reached = reached or running >= total
    return running, reached


def _covers_month(row: Mapping) -> bool:
    return row["status"] == PAID and bool(row["paid_at"]) and bool(row["period_end"]) and not fully_refunded(row)


def _close_refunded(rows, entitlements, now: datetime) -> None:
    # A full refund kept before the close rule left its add-ons open. They end before a new period opens.
    for row in rows:
        if fully_refunded(row):
            entitlements.close_for_invoice(row["name"], now)


def _cents(value: object) -> int | None:
    """Paddle sends amounts as strings of whole minor units, for example "7200"."""
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,14}", value):
        return int(value)
    return None
