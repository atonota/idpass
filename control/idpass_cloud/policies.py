"""ID-147: Save which sign-in methods an organization allows.

The methods are Google and passkey ("geçiş anahtarı"). A request may switch any of them on or
off. At least one method must stay on after the change. Otherwise nobody, also no administrator,
could sign in. Such a request changes nothing: the old choice stays and the reason is returned.

Only a signed-in user who has Frappe write permission on the organization and is an
administrator member of it may change the methods. Only the method fields are written.
The organization's name, owner and other identity fields are never touched.

Standalone use: save_login_methods() takes injected session, access and store.
Production use: the save() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
MEMBER_DOCTYPE = "Idpass Organization Member"
ADMIN_ROLE = "Admin"
METHODS = ("google", "passkey")
# Frappe field that holds each method on the organization record.
METHOD_FIELDS = {"google": "login_google", "passkey": "login_passkey"}
ALLOWED_FIELDS = frozenset({"organization", "methods"})
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
LAST_METHOD_REASON = (
    "En az bir giriş yöntemi açık kalmalı. Yoksa yönetici de giriş yapamaz."
)


class PolicyError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(PolicyError):
    pass


class NotSignedIn(PolicyError):
    pass


class PermissionDenied(PolicyError):
    pass


class SaveFailed(PolicyError):
    pass


class LastMethodRequired(PolicyError):
    """Refused change. `kept` holds the unchanged, still active choice."""

    def __init__(self, kept: dict):
        super().__init__(LAST_METHOD_REASON)
        self.kept = dict(kept)


def _clean_methods(value: object) -> dict:
    if not isinstance(value, Mapping) or not value:
        raise InvalidRequest("Giriş yöntemleri geçersiz")
    if set(value) - set(METHODS):
        raise InvalidRequest("Bilinmeyen giriş yöntemi var")
    changes = {}
    for method, enabled in value.items():
        # Only real booleans. "false" or 0 from a form is not guessed.
        if not isinstance(enabled, bool):
            raise InvalidRequest("Giriş yöntemleri geçersiz")
        changes[method] = enabled
    return changes


def _valid_state(state: object) -> dict | None:
    if not isinstance(state, Mapping) or set(state) != set(METHODS):
        return None
    if not all(isinstance(state[m], bool) for m in METHODS):
        return None
    return {m: state[m] for m in METHODS}


def save_login_methods(body: object, *, session, access, store) -> dict:
    """Change the allowed sign-in methods of one organization.

    session.current_user() -> str
    access.has_write_permission(user, organization) -> bool
    access.is_admin_member(user, organization) -> bool
    store.lock_organization(organization) -> bool    False when it does not exist
    store.get_methods(organization) -> {"google": bool, "passkey": bool}
    store.set_methods(organization, {"google": bool, "passkey": bool}) -> None
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    organization = body.get("organization")
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        raise InvalidRequest("Kurum numarası geçersiz")
    changes = _clean_methods(body.get("methods"))

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Bu kurum için yetkiniz yok")
    try:
        # The lock keeps two parallel changes from each turning off a different last method.
        exists = store.lock_organization(organization) is True
        allowed = (
            exists
            and access.has_write_permission(user, organization) is True
            and access.is_admin_member(user, organization) is True
        )
    except BACKEND_ERRORS:
        raise denied from None
    if not allowed:
        raise denied

    try:
        before = _valid_state(store.get_methods(organization))
    except BACKEND_ERRORS:
        before = None
    if before is None:
        raise SaveFailed("Giriş yöntemleri okunamadı")

    after = {**before, **changes}
    if not any(after.values()):
        raise LastMethodRequired(before)
    if after == before:
        return {"organization": organization, "methods": after, "status": "unchanged"}

    try:
        store.set_methods(organization, dict(after))
        saved = _valid_state(store.get_methods(organization))
    except BACKEND_ERRORS:
        raise SaveFailed("Giriş yöntemleri kaydedilemedi") from None
    if saved != after:
        raise SaveFailed("Giriş yöntemleri kaydedilemedi")
    return {"organization": organization, "methods": saved, "status": "saved"}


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


class FrappeOrganizationAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def has_write_permission(self, user: str, organization: str) -> bool:
        return bool(
            self._frappe.has_permission(
                ORGANIZATION_DOCTYPE, ptype="write", doc=organization, user=user
            )
        )

    def is_admin_member(self, user: str, organization: str) -> bool:
        return bool(
            self._frappe.db.exists(
                MEMBER_DOCTYPE,
                {"organization": organization, "user": user, "role": ADMIN_ROLE},
            )
        )


class FrappePolicyStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def lock_organization(self, organization: str) -> bool:
        # SELECT ... FOR UPDATE inside the request transaction.
        found = self._frappe.db.get_value(
            ORGANIZATION_DOCTYPE, organization, "name", for_update=True
        )
        return found == organization

    def get_methods(self, organization: str) -> dict:
        row = self._frappe.db.get_value(
            ORGANIZATION_DOCTYPE,
            organization,
            list(METHOD_FIELDS.values()),
            as_dict=True,
        )
        if not row:
            raise LookupError("organization")
        values = {}
        for method, field in METHOD_FIELDS.items():
            value = row.get(field)
            if value not in (0, 1):
                raise ValueError("method field")
            values[method] = value == 1
        return values

    def set_methods(self, organization: str, methods: dict) -> None:
        doc = self._frappe.get_doc(ORGANIZATION_DOCTYPE, organization)
        for method, field in METHOD_FIELDS.items():
            doc.set(field, 1 if methods[method] else 0)
        # save() runs Frappe's own permission and validation hooks.
        from .records import save_record

        save_record(doc)


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def save(**body):
    """Frappe endpoint: idpass_cloud.policies.save

    Frappe sends nested JSON as text. It is parsed here, before the strict checks.
    """
    body.pop("cmd", None)
    f = _require_frappe(None)
    if isinstance(body.get("methods"), str):
        try:
            body["methods"] = f.parse_json(body["methods"])
        except BACKEND_ERRORS:
            f.throw("Giriş yöntemleri geçersiz", f.ValidationError)
    try:
        return save_login_methods(
            body,
            session=FrappeSessionUser(),
            access=FrappeOrganizationAccess(),
            store=FrappePolicyStore(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except PolicyError as error:
        f.throw(str(error), f.ValidationError)
