"""ID-P289 (IP-U09): customer page /idpass-invoice. Shows the sales document of one paid invoice.

payments.sales_document() checks the session and the billing right of the invoice's own organization.
A missing, unpaid or foreign invoice gets the same refusal. The page only reads.
"""

from __future__ import annotations

from datetime import UTC, datetime

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import payments as _payments, plan as _plan
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import payments as _payments, plan as _plan

no_cache = 1

MONTHS = ("Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül", "Ekim",
          "Kasım", "Aralık")
DAYS = ("Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar")


def turkish_moment(value) -> str:
    if not value:
        return ""
    moment = datetime.fromisoformat(value).astimezone(UTC)
    return (f"{moment.day} {MONTHS[moment.month - 1]} {moment.year} {DAYS[moment.weekday()]} "
            f"günü, saat {moment:%H:%M} UTC")


def with_texts(doc: dict) -> dict:
    return {**doc, "paid_text": turkish_moment(doc["paid_at"]), "period_text": turkish_moment(doc["period_end"]),
            "movements": [{**m, "at_text": turkish_moment(m["at"])} for m in doc["movements"]]}


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    name = (getattr(f, "form_dict", None) or {}).get("invoice")
    try:
        context.doc = with_texts(_payments.sales_document(
            {"invoice": name}, session=_plan.FrappeSessionUser(f), access=_plan.FrappeBillingAccess(f),
            invoices=_payments.FrappeInvoices(f), organizations=_payments.FrappeOrganizations(f),
            refunds=_payments.FrappeRefunds(f),
        ))
    except (_payments.NotSignedIn, _payments.PermissionDenied, _plan.NotSignedIn) as error:
        f.throw(str(error), f.PermissionError)
    except (_payments.PaymentError, *_payments.BACKEND_ERRORS):
        f.throw("Bu belgeyi açamazsınız.", f.PermissionError)
    return context
