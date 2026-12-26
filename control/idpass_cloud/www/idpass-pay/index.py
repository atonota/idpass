"""ID-P356: payment page /idpass-pay for Paddle.

Paddle sends the customer to this page with ?_ptxn=<transaction>. Paddle.js then opens Paddle's own
card form over the page. Card data never reaches the panel. payments.paddle_checkout_page() checks
the session, the owner right and the open invoice of the transaction. The page only reads.
"""

from __future__ import annotations

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import overage_consent as _consent, payments as _payments, plan as _plan
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import overage_consent as _consent, payments as _payments, plan as _plan

no_cache = 1


def checkout_context(f, clock=None) -> dict:
    form = getattr(f, "form_dict", None) or {}
    base = f.utils.get_url("/idpass-quote")
    return _payments.paddle_checkout_page(
        {key: form[key] for key in form if key != "cmd"},
        session=_plan.FrappeSessionUser(f), access=_consent.FrappeOwnerAccess(f),
        invoices=_payments.FrappeInvoices(f), client_token=f.conf.get(_payments.PADDLE_CLIENT_TOKEN_SETTING),
        success_url=f"{base}?payment=done", cancel_url=f"{base}?payment=cancelled",
        **({"clock": clock} if clock is not None else {}),
    )


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    try:
        context.paddle = checkout_context(f)
    except (_payments.NotSignedIn, _payments.PermissionDenied, _plan.NotSignedIn) as error:
        f.throw(str(error), f.PermissionError)
    except (_payments.PaymentError, *_payments.BACKEND_ERRORS):
        f.throw("Bu ödeme sayfasını açamazsınız.", f.PermissionError)
    return context
