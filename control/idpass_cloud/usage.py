"""ID-148: Show the organization's monthly user count and the free users left.

The organization comes from the signed-in Frappe session: it must be one the user is a member
of. A request may name an organization only to choose among the user's own memberships. Asking
for another organization's numbers is refused with the same answer as a missing organization,
and that organization's total is never read.

Only totals are returned. No list of people leaves this module. The free limit comes from the
server record, never from the request. The free users left are limit minus used, never below 0.

Standalone use: monthly_usage() takes injected session, access, store and clock.
Production use: the summary() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime

from .outage import error_type

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
MEMBER_DOCTYPE = "Idpass Organization Member"
USAGE_DOCTYPE = "Idpass Monthly Usage"
ALLOWED_FIELDS = frozenset({"organization"})
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
MONTH = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
MAX_COUNT = 10**12


class UsageError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(UsageError):
    pass


class NotSignedIn(UsageError):
    pass


class PermissionDenied(UsageError):
    pass


class ReadFailed(UsageError):
    temporary = True


def _count(value: object) -> int:
    # bool is an int in Python. It is never a valid count.
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value <= MAX_COUNT
    ):
        raise ReadFailed("Kullanım bilgisi okunamadı")
    return value


def current_month(clock) -> str:
    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ReadFailed("Kullanım bilgisi okunamadı")
    return now.astimezone(UTC).strftime("%Y-%m")


def monthly_usage(
    body: object, *, session, access, store, clock=lambda: datetime.now(UTC)
) -> dict:
    """Return this month's totals for one of the session user's organizations.

    session.current_user() -> str
    access.member_organizations(user) -> list[str]
    access.can_read_usage(user, organization) -> bool
    store.monthly_active_users(organization, month) -> int
    store.free_user_limit(organization) -> int
    """
    if body is None:
        body = {}
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    requested = body.get("organization")
    if requested is not None and (
        not isinstance(requested, str) or not ORGANIZATION_ID.fullmatch(requested)
    ):
        raise InvalidRequest("Kurum numarası geçersiz")

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Bu kurumun kullanımını göremezsiniz")
    try:
        memberships = access.member_organizations(user)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(memberships, (list, tuple)) or not all(
        isinstance(m, str) for m in memberships
    ):
        raise denied
    memberships = sorted(set(memberships))

    if requested is None:
        if len(memberships) != 1:
            raise InvalidRequest("Kurumu seçin")
        organization = memberships[0]
    else:
        organization = requested
    # Checked before any usage is read. A foreign total is never loaded.
    if organization not in memberships:
        raise denied
    try:
        allowed = access.can_read_usage(user, organization) is True
    except BACKEND_ERRORS:
        allowed = False
    if not allowed:
        raise denied

    month = current_month(clock)
    try:
        used = store.monthly_active_users(organization, month)
        limit = store.free_user_limit(organization)
    except BACKEND_ERRORS:
        raise ReadFailed("Kullanım bilgisi okunamadı") from None
    used = _count(used)
    limit = _count(limit)

    return {
        "organization": organization,
        "month": month,
        "active_users": used,
        "free_limit": limit,
        "free_remaining": max(0, limit - used),
    }


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeSessionUser:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def current_user(self) -> str:
        user = getattr(getattr(self._frappe, "session", None), "user", None)
        if not isinstance(user, str) or user in ("", "Guest"):
            raise NotSignedIn("Oturum açmanız gerekiyor")
        return user


class FrappeUsageAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def member_organizations(self, user: str) -> list:
        return list(
            self._frappe.get_all(
                MEMBER_DOCTYPE, filters={"user": user}, pluck="organization"
            )
        )

    def can_read_usage(self, user: str, organization: str) -> bool:
        return bool(
            self._frappe.has_permission(
                ORGANIZATION_DOCTYPE, ptype="read", doc=organization, user=user
            )
        )


class FrappeUsageStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def monthly_active_users(self, organization: str, month: str) -> int:
        if not MONTH.fullmatch(month):
            raise ValueError("month")
        value = self._frappe.db.get_value(
            USAGE_DOCTYPE,
            {"organization": organization, "month": month},
            "active_users",
        )
        # The counter row is made at the first sign-in of the month. No row means nobody yet.
        return 0 if value is None else int(value)

    def free_user_limit(self, organization: str) -> int:
        value = self._frappe.db.get_value(
            ORGANIZATION_DOCTYPE, organization, "free_monthly_users"
        )
        if value is None:
            raise LookupError("limit")
        return int(value)


def _get_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["GET"])(fn)


@_get_endpoint
def summary(**body):
    """Frappe endpoint: idpass_cloud.usage.summary"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return monthly_usage(
            body,
            session=FrappeSessionUser(),
            access=FrappeUsageAccess(),
            store=FrappeUsageStore(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except UsageError as error:
        f.throw(str(error), error_type(f, error))
