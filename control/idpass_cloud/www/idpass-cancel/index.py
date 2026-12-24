"""ID-P291 (IP-U11): customer page /idpass-cancel. The account owner cancels an add-on.

The rules are the same as AddonCancellation in cloud/cancel.mjs:
- Only the owner of the account may cancel. The account comes from the signed-in Frappe session.
  A request may name an account only to choose among the user's own ones.
- The add-on stays open until the end of the paid period and closes exactly at that moment.
- The end comes from the stored period, never from the request or the local calendar day.
- Asking again returns the saved end and never moves it.
- A period that has already ended must be renewed first.
- The next invoice carries no charge for a cancelled add-on.

Only an existing add-on entered by a system manager can be cancelled.
Nothing here opens an add-on, takes a payment or returns a payment.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

ORGANIZATION_DOCTYPE = "Idpass Organization"
SUBSCRIPTION_DOCTYPE = "Idpass Addon Subscription"
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
ADDON_ID = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
VIEW_FIELDS = frozenset({"organization"})
CANCEL_FIELDS = frozenset({"organization", "addon"})
MAX_MINOR = 10**11
BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)

no_cache = 1


class CancelError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(CancelError):
    pass


class NotSignedIn(CancelError):
    pass


class PermissionDenied(CancelError):
    pass


class NotFound(CancelError):
    pass


def _moment(value) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("moment")
    return value.astimezone(UTC)


def _fields(body: object, allowed: frozenset) -> Mapping:
    if not isinstance(body, Mapping) or not set(body) <= allowed:
        raise InvalidRequest("Geçersiz istek")
    return body


def _owned_account(body: Mapping, session, owners) -> str:
    user = session.current_user()
    if not isinstance(user, str) or user in ("", "Guest"):
        raise NotSignedIn("Oturum açmanız gerekiyor")
    try:
        owned = [o for o in owners.owned_organizations(user) if isinstance(o, str)]
    except BACKEND_ERRORS:
        raise CancelError("Hesap bilgisi okunamadı") from None
    requested = body.get("organization")
    if requested is None:
        if len(owned) != 1:
            raise PermissionDenied("Bu işlem için yetkiniz yok")
        return owned[0]
    if not isinstance(requested, str) or not ORGANIZATION_ID.fullmatch(requested):
        raise InvalidRequest("Geçersiz hesap")
    # Another account answers the same as a missing one. Its record is never read.
    if requested not in owned:
        raise PermissionDenied("Bu işlem için yetkiniz yok")
    return requested


def _read(subscriptions, organization: str):
    try:
        row = subscriptions.read(organization)
    except BACKEND_ERRORS:
        raise CancelError("Abonelik kaydı yanıt vermedi") from None
    if row is None:
        return None
    try:
        if not isinstance(row, Mapping) or row.get("organization") != organization:
            raise ValueError("row")
        end = _moment(row.get("period_end"))
        addons = row.get("addons")
        if not isinstance(addons, Mapping):
            raise ValueError("addons")
        clean = {}
        for name, line in addons.items():
            monthly = line.get("monthly") if isinstance(line, Mapping) else None
            if (not isinstance(name, str) or name == "__proto__" or not ADDON_ID.fullmatch(name)
                    or isinstance(monthly, bool) or not isinstance(monthly, int)
                    or not 0 <= monthly <= MAX_MINOR):
                raise ValueError("line")
            cancel_at = line.get("cancel_at")
            clean[name] = {"monthly": monthly, "cancel_at": None if cancel_at is None else _moment(cancel_at)}
    except ValueError:
        raise CancelError("Geçersiz abonelik verisi") from None
    return {"period_end": end, "addons": clean}


def cancel_page(body: object, *, session, owners, subscriptions, clock=lambda: datetime.now(UTC)) -> dict:
    """What the owner sees now and what the next invoice will carry."""
    organization = _owned_account(_fields(body, VIEW_FIELDS), session, owners)
    now = _moment(clock())
    current = _read(subscriptions, organization)
    if current is None:
        return {"organization": organization, "period_end": None, "addons": [], "next_total": 0}
    end = current["period_end"]
    items = []
    for name, line in sorted(current["addons"].items()):
        cancel_at = line["cancel_at"]
        items.append({
            "name": name,
            "monthly": line["monthly"],
            "cancel_at": cancel_at,
            "active": cancel_at is None or now < cancel_at,
            "can_cancel": cancel_at is None and now < end,
            # The next period starts at the end of this one.
            "next_charge": 0 if cancel_at is not None and cancel_at <= end else line["monthly"],
        })
    return {"organization": organization, "period_end": end, "addons": items,
            "next_total": sum(item["next_charge"] for item in items)}


def cancel_addon(body: object, *, session, owners, subscriptions, clock=lambda: datetime.now(UTC),
                 displayed_end=None) -> dict:
    body = _fields(body, CANCEL_FIELDS)
    addon = body.get("addon")
    if not isinstance(addon, str) or addon == "__proto__" or not ADDON_ID.fullmatch(addon):
        raise InvalidRequest("Geçersiz ek hizmet")
    organization = _owned_account(body, session, owners)
    current = _read(subscriptions, organization)
    if current is None:
        raise NotFound("Abonelik bulunamadı")
    if displayed_end is not None and displayed_end != current["period_end"].isoformat():
        raise InvalidRequest("Dönem bilgisi değişti. Sayfayı yenileyin.")
    line = current["addons"].get(addon)
    if line is None:
        raise NotFound("Ek hizmet bulunamadı")
    if line["cancel_at"] is not None:
        return {"organization": organization, "addon": addon, "cancel_at": line["cancel_at"], "created": False}
    now = _moment(clock())
    if now >= current["period_end"]:
        raise CancelError("Dönem bilgisi güncel değil")
    cancel_at = current["period_end"]
    try:
        changed = subscriptions.schedule_cancel(organization, addon, cancel_at)
    except BACKEND_ERRORS:
        raise CancelError("Abonelik kaydı yanıt vermedi") from None
    saved = _read(subscriptions, organization)
    saved_at = ((saved or {}).get("addons", {}).get(addon) or {}).get("cancel_at")
    if saved_at is None:
        raise CancelError("İptal kaydedilemedi")
    # Another approved request may have saved the same end first.
    return {"organization": organization, "addon": addon, "cancel_at": saved_at,
            "created": changed is True and saved_at == cancel_at}


class FrappeSessionUser:
    def __init__(self, frappe_module):
        self._frappe = frappe_module

    def current_user(self) -> str:
        user = getattr(getattr(self._frappe, "session", None), "user", None)
        if not isinstance(user, str) or user in ("", "Guest"):
            raise NotSignedIn("Oturum açmanız gerekiyor")
        return user


class FrappeOwners:
    """The owner is the user saved on the organization record."""

    def __init__(self, frappe_module):
        self._frappe = frappe_module

    def owned_organizations(self, user: str) -> list:
        return list(self._frappe.get_all(ORGANIZATION_DOCTYPE, filters={"owner_user": user}, pluck="name"))


class FrappeSubscriptions:
    """Lock owner, membership and add-ons in that order until the POST transaction ends."""

    def __init__(self, site, *, posting):
        self.site = site
        self.posting = posting
        self._names = {}

    def read(self, organization):
        site = self.site
        user = FrappeSessionUser(site).current_user()
        member = {"organization": organization, "user": user, "role": "Admin"}
        get = site.db.get_value
        if not (
            site.has_permission(ORGANIZATION_DOCTYPE, ptype="write", doc=organization, user=user)
            and get(ORGANIZATION_DOCTYPE, organization, "owner_user", for_update=self.posting) == user
            and get("Idpass Organization Member", member, "name", for_update=self.posting)
        ):
            raise PermissionDenied("Bu işlem için yetkiniz yok")
        names = site.get_all(SUBSCRIPTION_DOCTYPE, filters={"organization": organization}, pluck="name")
        if not names:
            return None
        addons = {}
        end = None
        now = datetime.now(UTC)
        for name in sorted(names):
            row = get(SUBSCRIPTION_DOCTYPE, name,
                      ["organization", "addon", "monthly", "period_end", "cancel_at"],
                      as_dict=True, for_update=self.posting)
            if not row or row["organization"] != organization:
                raise ValueError("organization")
            addon = row["addon"]
            period = _moment(datetime.fromisoformat(row["period_end"]))
            if period <= now:
                continue
            if addon in addons or (end is not None and end != period):
                raise ValueError("ambiguous subscription")
            end = period
            cancelled = _moment(datetime.fromisoformat(row["cancel_at"])) if row["cancel_at"] else None
            if cancelled is not None and cancelled != period:
                raise ValueError("cancel_at")
            addons[addon] = {"monthly": row["monthly"], "cancel_at": cancelled}
            self._names[organization, addon] = name
        if end is None:
            return None
        return {"organization": organization, "period_end": end, "addons": addons}

    def schedule_cancel(self, organization, addon, cancel_at):
        if not self.posting:
            raise PermissionDenied("Bu işlem için yetkiniz yok")
        # The only write happens after the locked read, with no client-supplied row or date.
        self.site.db.set_value(SUBSCRIPTION_DOCTYPE, self._names[organization, addon], {
            "cancel_at": cancel_at.isoformat(), "cancelled_by": self.site.session.user,
        })
        return True


def get_context(context, frappe_module=None):
    f = frappe_module if frappe_module is not None else _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    form = dict(getattr(f, "form_dict", None) or {})
    # Frappe checks the CSRF token of a POST before this page runs.
    for key in ("cmd", "csrf_token"):
        form.pop(key, None)
    method = getattr(getattr(f, "request", None), "method", "GET")
    wiring = {"session": FrappeSessionUser(f), "owners": FrappeOwners(f),
              "subscriptions": FrappeSubscriptions(f, posting=method == "POST")}
    context.cancelled = None
    try:
        if method == "POST":
            displayed_end = form.pop("period_end", None) or ""
            context.cancelled = cancel_addon(form, displayed_end=displayed_end, **wiring)
        view = {"organization": form["organization"]} if "organization" in form else {}
        context.cancel = cancel_page(view, **wiring)
        end = context.cancel["period_end"]
        context.period_end = end.isoformat() if end is not None else ""
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except CancelError as error:
        f.throw(str(error), f.ValidationError)
    context.csrf_token = f.sessions.get_csrf_token()
    return context
