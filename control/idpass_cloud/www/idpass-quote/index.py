"""ID-P282: customer page /idpass-quote. Shows the monthly price quote made by the server.

The page never computes or stores a price. It reads the latest signed quote through
plan.monthly_quote(), which checks the session, the billing permission, the signature and the
total. Only the three signed lines are shown. An unsigned extra item never reaches the page.

This page only reads. It never confirms a quote and never starts a payment.
"""

from __future__ import annotations

from datetime import UTC, datetime

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import plan as _plan
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import plan as _plan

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
    return context
