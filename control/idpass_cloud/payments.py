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

ID-P359: the code is split by responsibility. payment_rules.py keeps the settings, errors and invoice
checks. payment_providers.py keeps the Stripe and Paddle adapters. payment_events.py keeps the signed
notifications. This module keeps checkout, the Frappe stores and the endpoints. It still exposes every
earlier name, so callers keep importing from payments.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

from . import overage_consent as _consent
from . import plan as _plan

from .payment_rules import (  # noqa: F401 - payments.py keeps every public and test-used name
    BACKEND_ERRORS,
    INVOICE_DOCTYPE,
    REFUND_DOCTYPE,
    REFUND_FAILURE_DOCTYPE,
    PRICE_VERSION,
    ADDON_DOCTYPE,
    SECRET_KEY_SETTING,
    WEBHOOK_SECRET_SETTING,
    PLAN,
    OPEN,
    PAID,
    ALLOWED_FIELDS,
    PAID_EVENTS,
    REFUND_EVENTS,
    ADDONS,
    TEST_KEY,
    WEBHOOK_SECRET,
    TEST_SESSION,
    PAYMENT_INTENT,
    CHARGE,
    REFUND,
    SEGMENT,
    SIGNATURE_TOLERANCE,
    PROVIDER_SETTING,
    PROVIDERS,
    PADDLE_KEY_SETTING,
    PADDLE_WEBHOOK_SECRET_SETTING,
    PADDLE_CLIENT_TOKEN_SETTING,
    PADDLE_SANDBOX_API,
    PADDLE_SANDBOX_KEY,
    PADDLE_CLIENT_TOKEN,
    PADDLE_WEBHOOK_SECRET,
    PADDLE_TRANSACTION,
    PADDLE_ADJUSTMENT,
    PADDLE_PAID_EVENTS,
    PADDLE_PAID_STATUSES,
    PADDLE_REFUND_EVENTS,
    CHECKOUT_MIN,
    CHECKOUT_MAX,
    LOGGED,
    MAX_BODY_BYTES,
    INVOICE_FIELDS,
    CENT_FIELDS,
    PaymentError,
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    NotApproved,
    CheckoutUnavailable,
    LINE_KINDS,
    invoice_name,
    _moment_text,
    _https,
    _segment,
    add_month,
    addon_lines,
    _clean_invoice,
    fully_refunded,
    refund_owed,
    refund_tax,
    refund_totals,
    settled_parts,
    owed_cents,
    _covers_month,
    _cents,
    _close_refunded,
)
from .payment_providers import (  # noqa: F401 - payments.py keeps every public and test-used name
    _NoRedirect,
    StripeTestCheckout,
    PaddleTestCheckout,
)
from .payment_events import (  # noqa: F401 - payments.py keeps every public and test-used name
    verify_stripe_signature,
    _result,
    apply_stripe_event,
    _keep_payment,
    _apply_refund,
    _keep_refund,
    _keep_failure,
    _count_refunds,
    _close_if_refunded,
    verify_paddle_signature,
    apply_paddle_event,
    _apply_paddle_refund,
    handle_webhook,
    handle_paddle_webhook,
)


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
        if refund_owed(_clean_invoice(invoice_found)):
            raise CheckoutUnavailable("Bu teklif artık ödenemez. Güncel teklif isteyin.")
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
        "price_version": PRICE_VERSION, "month_released_at": None,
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




def reconcile_payment(invoice: Mapping, payment: Mapping, *, settled_elsewhere: int = 0) -> dict:
    """Compare the panel's paid invoice with Stripe's payment, charge and balance transaction.

    settled_elsewhere is the part of the refunded total that did not go back through Stripe.
    """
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
    if charge.get("amount_refunded", 0) != row["refunded_cents"] - settled_elsewhere:
        problems.append("refunded")
    return {"status": "mismatch" if problems else "match", "invoice": row["name"],
            "payment_intent": payment.get("id"), "charge": charge.get("id"), "balance_transaction": balance.get("id"),
            "amount": row["total_cents"], "currency": row["currency"], "refunded": row["refunded_cents"],
            "problems": problems}


def document_number(invoice: str) -> str:
    return "IDP-" + invoice[:12].upper()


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
    kept, failures = refunds.for_invoice(name), refunds.failures_for_invoice(name)
    owed, owed_tax = owed_cents(invoice, failures, kept)
    # A refund stands at the moment the provider created it, so its own failure always comes after it.
    steps = [(row["created_at"] or row["refunded_at"], 0, "refund", row) for row in kept]
    steps += [(row["failed_at"], 1, "refund-failed", row) for row in failures]
    steps += [(row["settled_at"], 2, "refund-settled", row) for row in failures
              if row["settled_cents"] + row["settled_tax_cents"]]
    movements = [{"kind": "payment", "amount": _plan.money(invoice["total_cents"]), "at": invoice["paid_at"]}]
    for at, _order, kind, row in sorted(steps, key=lambda step: (step[0], step[1], step[3]["name"])):
        cents = row["settled_cents"] if kind == "refund-settled" else row["amount_cents"]
        movements.append({"kind": kind, "amount": _plan.money(cents), "at": at, "refund": row["name"]})
        tax = row["settled_tax_cents"] if kind == "refund-settled" else \
            refund_tax(row) if kind == "refund" else row["tax_cents"]
        movements[-1]["tax_known"] = tax is not None
        if tax:
            movements[-1]["with_tax"] = _plan.money(cents + tax)
    return {
        "number": document_number(name),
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
        # The debt holds the tax. Every other amount here excludes it.
        "owed": _plan.money(owed),
        "owed_tax": None if owed_tax is None else _plan.money(owed_tax),
        "movements": movements,
    }


def _reference(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 140 or not value.isprintable() \
            or "<" in value or ">" in value:  # Frappe rewrites text that looks like HTML.
        raise InvalidRequest(f"{name} geçersiz. En çok 140 karakter yazın. < ve > işaretlerini yazmayın.")
    return value.strip()


def report_failed_refund(body: object, *, user: str, invoices, entitlements, refunds,
                         clock=lambda: datetime.now(UTC), log=None) -> dict:
    """Open the debt of a Paddle refund that failed after its approval. Paddle sends no notice for that.

    document is the number of the customer's sales document. It and amount_cents must match the kept
    refund, so a refund id copied from another customer opens no debt. amount_cents is Paddle's total with
    tax. If the kept refund has no known tax, the person also types tax_cents from Paddle's page.
    failed_on is the day Paddle names, as YYYY-MM-DD. reference is the number of Paddle's message.
    refunds.read(refund_id) -> row | None
    """
    if not isinstance(body, Mapping) or set(body) - {"tax_cents"} != {"refund", "document", "amount_cents", "failed_on", "reference"}:
        raise InvalidRequest("İstek geçersiz")
    refund_id, amount = body["refund"], body["amount_cents"]
    if not isinstance(refund_id, str) or not PADDLE_ADJUSTMENT.fullmatch(refund_id):
        # Stripe reports its own failures with a signed notice.
        raise InvalidRequest("Paddle iade numarası geçersiz")
    reference, now = _reference(body["reference"], "Mesaj numarası"), clock()
    refund = refunds.read(refund_id)
    if refund is None:
        raise InvalidRequest("İade kaydı bulunamadı")
    if body["document"] != document_number(refund["invoice"]):
        raise InvalidRequest("Satış belgesi numarası bu iadeyle eşleşmiyor.")
    total = _cents(amount) if isinstance(amount, str) else amount
    known, typed = refund_tax(refund), body.get("tax_cents")
    typed = _cents(typed) if isinstance(typed, str) else typed
    if known is None and typed is None:
        raise InvalidRequest("Bu iadenin vergisi kayıtta yok. Paddle'daki vergi tutarını tax_cents alanına yazın.")
    tax = known if typed is None else typed
    if type(tax) is not int or tax < 0 or known not in (None, tax):
        raise InvalidRequest("Vergi tutarı iade kaydıyla aynı değil.")
    amount = refund["amount_cents"]
    if type(total) is not int or total != amount + tax:
        raise InvalidRequest("Tutar iade kaydıyla aynı değil. Vergi dahil tutarı yazın.")
    made = datetime.fromisoformat(refund["created_at"] or refund["refunded_at"])
    try:
        day = date.fromisoformat(body["failed_on"])
    except (TypeError, ValueError):
        raise InvalidRequest("Tarihi yıl, ay ve gün olarak yazın. Örneğin 2026-12-29.") from None
    # The day may already have begun where the person is.
    if not made.date() <= day <= (now + timedelta(hours=14)).date():
        raise InvalidRequest("Tarih iadeden önce ya da gelecekte olamaz.")
    failed = min(now, max(made, datetime(day.year, day.month, day.day, tzinfo=UTC)))
    details = {"refund": refund_id, "payment_intent": refund["payment_intent"], "amount": amount,
               "tax": tax, "reported_by": user, "reference": reference}
    answer = _keep_failure(refund_id, amount, refund["currency"], refund["payment_intent"], None, details,
                           invoices=invoices, entitlements=entitlements, refunds=refunds, now=now, log=log,
                           made=_moment_text(made), failed=_moment_text(failed),
                           reported={"tax_cents": tax, "reported_by": user, "report_reference": reference})
    if answer["status"] == "kept":
        raise InvalidRequest("Bu iade faturayla eşleşmedi.")
    if any(row["name"] == refund_id and row["tax_cents"] != tax for row in refunds.failures_for_invoice(refund["invoice"])):
        raise InvalidRequest("Bu iade daha önce başka bir vergi tutarıyla kaydedildi.")
    return {**answer, "refund": refund_id}


def settle_failed_refund(body: object, *, user: str, invoices, entitlements, refunds,
                         clock=lambda: datetime.now(UTC)) -> dict:
    """Record once how the debt of a failed refund ended. This moves no money.

    sent_cents is the part, with tax, a person returned outside the payment provider. reference is its receipt number.
    sent_tax_cents is the tax in it. It is needed only if a part of the debt was sent.
    The rest, if any, must show in another record of the same invoice: a newer refund, a debt that is still
    open, or money recorded with another debt. sent_cents 0 says that such a record carries all of it.
    refunds.invoice_of_failure(refund_id) -> invoice name | None
    refunds.settle_failure(refund_id, values)
    """
    if not isinstance(body, Mapping) or set(body) - {"sent_tax_cents"} != {"refund", "sent_cents", "reference"}:
        raise InvalidRequest("İstek geçersiz")
    refund_id, sent, reference = body["refund"], body["sent_cents"], body["reference"]
    if not isinstance(refund_id, str) or not (REFUND.fullmatch(refund_id) or PADDLE_ADJUSTMENT.fullmatch(refund_id)):
        raise InvalidRequest("İade numarası geçersiz")
    # A form sends the number as text.
    sent = _cents(sent) if isinstance(sent, str) else sent
    if isinstance(sent, bool) or not isinstance(sent, int) or sent < 0:
        raise InvalidRequest("Gönderilen tutar geçersiz")
    sent_tax = body.get("sent_tax_cents")
    if sent_tax is not None:
        sent_tax = _cents(sent_tax) if isinstance(sent_tax, str) else sent_tax
        if type(sent_tax) is not int or sent_tax < 0:
            raise InvalidRequest("Gönderilen vergi geçersiz")
    reference = _reference(reference, "Dekont numarası")
    name = refunds.invoice_of_failure(refund_id)
    # The webhooks lock the invoice first too, so a notice and this record wait for each other.
    found = invoices.read(name, for_update=True) if name else None
    if found is None:
        raise InvalidRequest("Başarısız iade kaydı bulunamadı")
    invoice = _clean_invoice(found)
    rows, failures = refunds.history(name)
    failure = next(row for row in failures if row["name"] == refund_id)
    others = [row for row in failures if row["name"] != refund_id]
    if failure["settled_at"]:
        if (failure["settled_cents"] + failure["settled_tax_cents"], failure["settlement_reference"]) == (sent, reference) \
                and sent_tax in (None, failure["settled_tax_cents"]):
            return {"status": "duplicate", "refund": refund_id}
        raise InvalidRequest("Bu borç daha önce kapatıldı.")
    if sent and any(row["settled_cents"] + row["settled_tax_cents"] and row["settlement_reference"] == reference for row in others):
        raise InvalidRequest("Bu dekont numarası başka bir borç için yazıldı. "
                             "Aynı havale bu borcu da ödediyse numaranın sonuna "
                             "/2, /3 gibi kullanılmamış bir sıra ekleyin.")
    part, tax = settled_parts(sent, sent_tax, failure, invoice, rows, failures)
    now = clock()
    refunds.settle_failure(refund_id, {"status": "Settled", "settled_at": _moment_text(now), "settled_by": user,
                                       "settled_cents": part, "settled_tax_cents": tax,
                                       "settlement_reference": reference})
    _count_refunds(invoice, invoices=invoices, entitlements=entitlements, refunds=refunds, now=now)
    return {"status": "settled", "refund": refund_id}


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




def open_debts(organization: str, *, invoices, refunds) -> list:
    """Every invoice of the organization whose failed refund is still owed. An older quote's debt stays in view."""
    failures = {}
    for row in refunds.failures_for_organization(organization):
        failures.setdefault(row["invoice"], []).append(row)
    debts = []
    for name in sorted(failures):
        invoice = _clean_invoice(invoices.read(name))
        owed, tax = owed_cents(invoice, failures[name], refunds.for_invoice(name))
        if owed or tax is None:
            debts.append({"invoice": name, "number": document_number(name), "owed": _plan.money(owed),
                          "tax": None if tax is None else _plan.money(tax), "currency": invoice["currency"]})
    return debts


def payment_state(quote: Mapping, *, user: str, is_owner: bool, consent, invoice, now: datetime) -> dict:
    """What the quote page offers: approve, pay, waiting, expired, paid, refunded, refund-owed or owner-only."""
    if invoice is not None:
        row = _clean_invoice(invoice)
        if fully_refunded(row):
            return {"status": "refund-owed" if refund_owed(row) else "refunded", "invoice": row["name"]}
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

    def release_month(self, name: str, at: str) -> None:
        self._frappe.db.set_value(INVOICE_DOCTYPE, name, "month_released_at", at)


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
                 "tax_cents", "tax_known", "created_at", "refunded_at")
REFUND_FAILURE_FIELDS = ("name", "invoice", "organization", "amount_cents", "currency", "payment_intent",
                         "failure_reason", "created_at", "failed_at", "status", "settled_at", "settled_by", "settled_cents",
                         "settled_tax_cents", "tax_cents", "settlement_reference", "reported_by", "report_reference")


class FrappeRefunds:
    """Refund and failure rows are named by the provider's refund id. The primary key keeps one row of each."""

    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def for_invoice(self, invoice: str) -> list:
        return self._rows(REFUND_DOCTYPE, REFUND_FIELDS, {"invoice": invoice}, False)

    def record_once(self, row: dict) -> dict:
        f = self._frappe
        doc = f.get_doc({"doctype": REFUND_DOCTYPE, **{k: v for k, v in row.items() if k != "name" and v is not None}})
        doc.name = row["name"]
        try:
            doc.insert(ignore_permissions=True)
        except f.DuplicateEntryError:
            return {"created": False, "refund": row}
        return {"created": True, "refund": row}

    def _rows(self, kind: str, fields, filters: dict, for_update: bool) -> list:
        rows = self._frappe.db.get_values(kind, filters, list(fields), as_dict=True, for_update=for_update)
        return [dict(row) for row in rows]

    def read(self, refund_id: str):
        row = self._frappe.db.get_value(REFUND_DOCTYPE, refund_id, list(REFUND_FIELDS), as_dict=True)
        return dict(row) if row else None

    def invoice_of_failure(self, refund_id: str):
        return self._frappe.db.get_value(REFUND_FAILURE_DOCTYPE, refund_id, "invoice")

    def failures_for_invoice(self, invoice: str) -> list:
        return self._rows(REFUND_FAILURE_DOCTYPE, REFUND_FAILURE_FIELDS, {"invoice": invoice}, False)

    def failures_for_organization(self, organization: str) -> list:
        return self._rows(REFUND_FAILURE_DOCTYPE, REFUND_FAILURE_FIELDS, {"organization": organization}, False)

    def history(self, invoice: str) -> tuple[list, list]:
        # A plain read may miss a row that another request just committed. Two notices may
        # still wait for each other in the database. Then one of them rolls back and is sent again.
        return (self._rows(REFUND_DOCTYPE, REFUND_FIELDS, {"invoice": invoice}, True),
                self._rows(REFUND_FAILURE_DOCTYPE, REFUND_FAILURE_FIELDS, {"invoice": invoice}, True))

    def record_failure_once(self, row: dict) -> bool:
        f = self._frappe
        doc = f.get_doc({"doctype": REFUND_FAILURE_DOCTYPE,
                         **{k: v for k, v in row.items() if k != "name" and v is not None}})
        doc.name = row["name"]
        try:
            doc.insert(ignore_permissions=True)
        except f.DuplicateEntryError:
            return False
        return True

    def settle_failure(self, refund_id: str, values: dict) -> None:
        self._frappe.db.set_value(REFUND_FAILURE_DOCTYPE, refund_id, values)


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
        elsewhere = sum(item["settled_cents"] or 0 for item in FrappeRefunds(f).failures_for_invoice(invoice))
        return reconcile_payment(row, stripe_from_frappe(f).payment_view(row["payment_intent"]),
                                 settled_elsewhere=elsewhere)
    except PaymentError as error:
        f.throw(str(error), f.ValidationError)


@_post
def report_refund_failure(refund=None, document=None, amount_cents=None, failed_on=None, reference=None,
                          tax_cents=None, **_ignored):
    """Frappe endpoint: idpass_cloud.payments.report_refund_failure. A System Manager enters Paddle's news."""
    f = _require_frappe(None)
    if "System Manager" not in f.get_roles():
        f.throw("Bu işlem için yetkiniz yok", f.PermissionError)
    try:
        return report_failed_refund({"refund": refund, "document": document, "amount_cents": amount_cents,
                                     "failed_on": failed_on, "reference": reference, "tax_cents": tax_cents},
                                    user=f.session.user, invoices=FrappeInvoices(f),
                                    entitlements=FrappeEntitlements(f), refunds=FrappeRefunds(f),
                                    log=_log(f, "Paddle"))
    except PaymentError as error:
        f.throw(str(error), f.ValidationError)
    except BACKEND_ERRORS:
        f.throw("Kayıt yazılamadı. Yeniden deneyin.", f.ValidationError)


@_post
def settle_refund(refund=None, sent_cents=None, reference=None, sent_tax_cents=None, **_ignored):
    """Frappe endpoint: idpass_cloud.payments.settle_refund. A System Manager records how the money went back."""
    f = _require_frappe(None)
    if "System Manager" not in f.get_roles():
        f.throw("Bu işlem için yetkiniz yok", f.PermissionError)
    try:
        return settle_failed_refund({"refund": refund, "sent_cents": sent_cents, "reference": reference,
                                     "sent_tax_cents": sent_tax_cents},
                                    user=f.session.user, invoices=FrappeInvoices(f),
                                    entitlements=FrappeEntitlements(f), refunds=FrappeRefunds(f))
    except PaymentError as error:
        f.throw(str(error), f.ValidationError)
    except BACKEND_ERRORS:
        f.throw("Kayıt yazılamadı. Yeniden deneyin.", f.ValidationError)
