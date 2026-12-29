"""ID-P282: customer page /idpass-quote. Shows the monthly price quote made by the server.

The page never computes or stores a price. It reads the latest signed quote through
plan.monthly_quote(), which checks the session, the billing permission, the signature and the
total. Only the three signed lines are shown. An unsigned extra item never reaches the page.

ID-P350: the page also offers the next step of the paid path to the organization owner. First the
owner approves the quote (overage_consent.accept). Then the owner opens the test payment page of
the configured provider (payments.start). ID-P356: the provider is Stripe or Paddle. After the provider
reports the payment, the page shows the paid invoice.
GET never writes. Both buttons post to endpoints that check everything again on the server.
"""

from __future__ import annotations

from datetime import UTC, datetime

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import overage_consent as _consent, payments as _payments, plan as _plan
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import overage_consent as _consent, payments as _payments, plan as _plan

no_cache = 1

MONTHS = ("Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül", "Ekim",
          "Kasım", "Aralık")
DAYS = ("Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar")


def _turkish_moment(value: str) -> str:
    moment = datetime.fromisoformat(value).astimezone(UTC)
    return (f"{moment.day} {MONTHS[moment.month - 1]} {moment.year} {DAYS[moment.weekday()]} "
            f"günü, saat {moment:%H:%M} UTC")


def quote_page(body: object, *, session, access, store, verifier, clock=lambda: datetime.now(UTC)) -> dict:
    quote = _plan.monthly_quote(body, session=session, access=access, store=store, verifier=verifier,
                                clock=clock)
    if quote.get("expires_at"):
        quote = {**quote, "expires_text": _turkish_moment(quote["expires_at"])}
    return quote


NOTICES = frozenset({"done", "cancelled"})
BUTTONS = frozenset({"approve", "pay", "waiting"})


def payment_panel(f, quote: dict, notice=None) -> dict:
    """The paid path step and the open debts. A problem in one of them never hides the other."""
    panel = _payment_step(f, quote, notice)
    try:
        panel["debts"] = _payments.open_debts(quote["organization"], invoices=_payments.FrappeInvoices(f),
                                              refunds=_payments.FrappeRefunds(f)) if quote.get("organization") else []
    except (_payments.PaymentError, *_payments.BACKEND_ERRORS):
        panel["debts"], panel["debts_unknown"] = [], True
    if panel["status"] == "refunded" and (panel.get("debts_unknown")
                                          or panel["invoice"] in [debt["invoice"] for debt in panel["debts"]]):
        # The invoice came back in full, but its tax did not, or nobody can tell now.
        panel["status"] = "refund-owed"
    return panel


def _payment_step(f, quote: dict, notice) -> dict:
    """The paid path step for the session user. Any doubt shows no button."""
    notice = notice if notice in NOTICES else None
    try:
        organization = quote["organization"]
        user = _plan.FrappeSessionUser(f).current_user()
        owner = _consent.FrappeOwnerAccess(f).is_owner(user, organization) is True
        invoice = approval = None
        if quote.get("quote_id"):
            invoice = _payments.FrappeInvoices(f).read(_payments.invoice_name(organization, quote["quote_id"]))
            if owner:
                approval = _payments.FrappeConsents(f).read(organization, quote["quote_id"])
        state = _payments.payment_state(quote, user=user, is_owner=owner, consent=approval, invoice=invoice,
                                        now=datetime.now(UTC))
        if state["status"] == "paid":
            state["period_text"] = _turkish_moment(state["period_end"])
        if state["status"] in BUTTONS:
            token = f.sessions.get_csrf_token()
            if not isinstance(token, str) or not token.strip():
                return {"status": "unavailable", "notice": notice}
            state["csrf"] = token
    except (_plan.PlanError, _consent.ConsentError, _payments.PaymentError, *_payments.BACKEND_ERRORS):
        return {"status": "unavailable", "notice": notice}
    return {**state, "notice": notice}


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    body = {}
    requested = (getattr(f, "form_dict", None) or {}).get("organization")
    if requested is not None:
        body["organization"] = requested
    try:
        context.quote = quote_page(
            body,
            session=_plan.FrappeSessionUser(f),
            access=_plan.FrappeBillingAccess(f),
            store=_plan.FrappeQuoteStore(f),
            verifier=_plan.verifier_from_frappe(f),
        )
    except (_plan.NotSignedIn, _plan.PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except _plan.PlanError as error:
        f.throw(str(error), f.ValidationError)
    except ValueError:
        f.throw("Teklif doğrulanamadı", f.ValidationError)
    context.payment = payment_panel(f, context.quote, (getattr(f, "form_dict", None) or {}).get("payment"))
    return context
