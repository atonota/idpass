"""Signed Stripe and Paddle notifications: payments and refunds. Split from payments.py (ID-P359)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime

from .payment_rules import (
    BACKEND_ERRORS,
    CHARGE,
    MAX_BODY_BYTES,
    OPEN,
    PADDLE_ADJUSTMENT,
    PADDLE_PAID_EVENTS,
    PADDLE_PAID_STATUSES,
    PADDLE_REFUND_EVENTS,
    PADDLE_TRANSACTION,
    PAID,
    PAID_EVENTS,
    PAYMENT_INTENT,
    PaymentError,
    REFUND,
    REFUND_EVENTS,
    SEGMENT,
    SIGNATURE_TOLERANCE,
    TEST_SESSION,
    _clean_invoice,
    _cents,
    _close_refunded,
    _covers_month,
    _moment_text,
    add_month,
    fully_refunded,
)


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


def handle_webhook(raw: bytes, signature: str, *, secret: str, invoices, entitlements,
                   clock=lambda: datetime.now(UTC), log=None, refunds=None) -> tuple[int, dict]:
    """HTTP answer for Stripe: 400 for an untrusted call, 503 to ask for a retry, otherwise 200."""
    try:
        result = apply_stripe_event(raw, signature, secret=secret, invoices=invoices, entitlements=entitlements,
                                    clock=clock, log=log, refunds=refunds)
    except (PaymentError, *BACKEND_ERRORS):
        return 503, _result("retry")
    return (400 if result["status"] == "rejected" else 200), result


def handle_paddle_webhook(raw: bytes, signature: str, *, secret: str, invoices, entitlements,
                          clock=lambda: datetime.now(UTC), log=None, refunds=None) -> tuple[int, dict]:
    """HTTP answer for Paddle: 400 for an untrusted call, 503 to ask for a retry, otherwise 200."""
    try:
        result = apply_paddle_event(raw, signature, secret=secret, invoices=invoices, entitlements=entitlements,
                                    clock=clock, log=log, refunds=refunds)
    except (PaymentError, *BACKEND_ERRORS):
        return 503, _result("retry")
    return (400 if result["status"] == "rejected" else 200), result
