"""ID-P255: customer page /idpass-usage. Shows the free limit and the paid usage approval option.

The organization comes from the signed-in Frappe session through usage.monthly_usage(). Another
organization's numbers are never read. The overage record is read only after that check.

GET never writes. Only the POST endpoint records explicit consent for a signed price.
The cloud service owns the 30-day clock. A Frappe receipt alone never authorizes a charge.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import overage_consent as _consent, plan as _plan, usage as _usage
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import overage_consent as _consent, plan as _plan, usage as _usage

InvalidRequest = _usage.InvalidRequest
UsageError = _usage.UsageError
NotSignedIn = _usage.NotSignedIn
PermissionDenied = _usage.PermissionDenied

GRACE = timedelta(days=30)
no_cache = 1


def _moment(value):
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("moment")
    return value.astimezone(UTC)


def _decide(overage: int, record, now: datetime) -> dict:
    if overage == 0:
        return {"status": "within-limit", "first_overage_at": None, "grace_ends_at": None,
                "charge_allowed": False, "show_approval_option": False}
    blocked = {"status": "approval-required", "first_overage_at": None, "grace_ends_at": None,
               "charge_allowed": False, "show_approval_option": True}
    if not isinstance(record, Mapping):
        return blocked
    try:
        first = _moment(record.get("first_overage_at"))
        approved = record.get("approved_at")
        approved = None if approved is None else _moment(approved)
    except ValueError:
        return blocked
    # A first overage later than now is a broken record. Do not trust it.
    if first > now:
        return blocked
    ends = first + GRACE
    base = {"first_overage_at": first, "grace_ends_at": ends}
    if now < ends:
        return {"status": "grace", **base, "charge_allowed": False, "show_approval_option": True}
    # An approval older than the first overage, or from the future, allows no charge.
    if approved is None or approved < first or approved > now:
        return {"status": "approval-required", **base, "charge_allowed": False,
                "show_approval_option": True}
    return {"status": "billable", **base, "charge_allowed": True, "show_approval_option": False}


def usage_page(body: object, *, session, access, store, grace=None, clock=lambda: datetime.now(UTC)) -> dict:
    """grace.read(organization) -> None or {"first_overage_at": datetime, "approved_at": datetime | None}"""
    totals = _usage.monthly_usage(body, session=session, access=access, store=store, clock=clock)
    now = _moment(clock())
    overage = max(0, totals["active_users"] - totals["free_limit"])
    record = None
    if overage and grace is not None:
        try:
            record = grace.read(totals["organization"])
        except _usage.BACKEND_ERRORS:
            record = None
    return {**totals, "overage": overage, **_decide(overage, record, now)}


def _approval(f, organization):
    """Only expose the current owner's verified quote or a matching receipt."""
    unavailable = {"status": "unavailable"}
    try:
        user = _plan.FrappeSessionUser(f).current_user()
        if not _consent.FrappeOwnerAccess(f).is_owner(user, organization):
            return {"status": "owner-only"}
        quote = _plan.monthly_quote(
            {"organization": organization}, session=_plan.FrappeSessionUser(f),
            access=_plan.FrappeBillingAccess(f), store=_plan.FrappeQuoteStore(f),
            verifier=_plan.verifier_from_frappe(f),
        )
        if not quote["can_confirm"]:
            return unavailable
        name = _consent.consent_name(organization, quote["quote_id"])
        if f.db.exists(_consent.CONSENT_DOCTYPE, name):
            row = _consent.FrappeConsentStore(f)._read(name)
            expected = {"organization": organization, "quote_id": quote["quote_id"],
                        "currency": quote["currency"], "total_cents": int(quote["total"].replace(".", ""))}
            saved = _consent._saved(row, expected)
            if saved["accepted_by"] != user or datetime.fromisoformat(saved["accepted_at"]) > datetime.now(UTC):
                return unavailable
            return {"status": "recorded", "quote": quote}
        token = f.sessions.get_csrf_token()
        if not isinstance(token, str) or not token.strip():
            return unavailable
        return {"status": "available", "quote": quote, "csrf": token}
    except (_plan.PlanError, _consent.ConsentError, *_usage.BACKEND_ERRORS):
        return unavailable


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
        context.usage = usage_page(
            body,
            session=_usage.FrappeSessionUser(f),
            access=_usage.FrappeUsageAccess(f),
            store=_usage.FrappeUsageStore(f),
        )
        context.approval = _approval(f, context.usage["organization"]) if context.usage["overage"] else None
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except UsageError as error:
        f.throw(str(error), f.ValidationError)
    return context
