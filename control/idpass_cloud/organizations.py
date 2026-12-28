"""ID-142: Bind a new organization record to the verified owner of the Frappe session.

The owner always comes from the signed-in Frappe session. The request body only names the
organization. A body that carries any other field, such as an owner, is rejected as a whole,
so nobody can open an organization in another person's name.

The owner's persistent identity is the Keycloak subject that Frappe keeps in "User Social Login".
A Frappe user name can change (for example a new e-mail address). The Keycloak subject does not.
Nothing here reads, copies or stores a password.

ID-P221: the first organization is free and needs no card. A card or plan field in the body is
rejected like any other field. Running the same start again returns the same organization with
created=False, so a repeated click never opens a second organization.

Standalone use: register_organization() takes a session and a store. Tests inject their own.
Production use: the create_organization() endpoint wires the Frappe session and the Frappe store.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

from .locks import lock_and_refresh
from .outage import error_type

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
KEYCLOAK_PROVIDER = "keycloak"
# The only field a caller may send.
ALLOWED_FIELDS = frozenset({"organization_name"})
MAX_NAME_LENGTH = 140
# Same shape as a Keycloak subject elsewhere in idpass.
SUBJECT = re.compile(r"^[A-Za-z0-9._~-]{1,255}$")


class OrganizationError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(OrganizationError):
    pass


class NotSignedIn(OrganizationError):
    pass


class SaveFailed(OrganizationError):
    temporary = True


@dataclass(frozen=True)
class Owner:
    user: str
    subject: str


def _clean_name(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidRequest("Kurum adı geçersiz")
    name = unicodedata.normalize("NFC", value).strip()
    if not name or len(name) > MAX_NAME_LENGTH:
        raise InvalidRequest("Kurum adı geçersiz")
    if any(unicodedata.category(ch).startswith("C") for ch in name):
        raise InvalidRequest("Kurum adı geçersiz")
    return name


def _valid_owner(owner: object) -> Owner:
    if (
        not isinstance(owner, Owner)
        or not isinstance(owner.user, str)
        or owner.user.strip() in ("", "Guest")
        or not isinstance(owner.subject, str)
        or not SUBJECT.fullmatch(owner.subject)
        or owner.subject in (".", "..")
    ):
        raise NotSignedIn("Oturum doğrulanamadı")
    return owner


def register_organization(body: object, *, session, store) -> dict:
    """Create one organization owned by the session owner.

    session.current_owner() -> Owner   the verified owner of the current session
    store.insert(title=, owner=) -> {name, organization_name, owner_subject, owner_user}
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    unknown = set(body) - ALLOWED_FIELDS
    if unknown:
        # An owner in the body is never used and never ignored silently.
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    title = _clean_name(body.get("organization_name"))

    try:
        owner = session.current_owner()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    owner = _valid_owner(owner)

    # ID-P221: the same start again shows the same organization. It never opens a second one.
    find = getattr(store, "find", None)
    try:
        record = find(title=title, owner=owner) if find is not None else None
        created = record is None
        if created:
            record = store.insert(title=title, owner=owner)
    except BACKEND_ERRORS:
        raise SaveFailed("Kurum kaydedilemedi") from None

    # Never report success for a record that does not carry this owner.
    if (
        not isinstance(record, Mapping)
        or not isinstance(record.get("name"), str)
        or not record.get("name")
        or record.get("organization_name") != title
        or record.get("owner_subject") != owner.subject
        or record.get("owner_user") != owner.user
    ):
        raise SaveFailed("Kurum kaydedilemedi")

    result = {
        "name": record["name"],
        "organization_name": title,
        "owner_subject": owner.subject,
        "created": created,
    }
    free_users = record.get("free_monthly_users")
    if free_users is not None:
        if isinstance(free_users, bool) or not isinstance(free_users, int) or free_users < 0:
            raise SaveFailed("Kurum kaydedilemedi")
        result["free_monthly_users"] = free_users
    return result


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeSessionOwner:
    """Reads the owner from the real Frappe session and its Keycloak link."""

    def __init__(self, frappe_module=None, provider: str = KEYCLOAK_PROVIDER):
        self._frappe = _require_frappe(frappe_module)
        self._provider = provider

    def current_owner(self) -> Owner:
        f = self._frappe
        user = getattr(getattr(f, "session", None), "user", None)
        if not isinstance(user, str) or user in ("", "Guest"):
            raise NotSignedIn("Oturum açmanız gerekiyor")
        subject = f.db.get_value(
            "User Social Login",
            {"parent": user, "parenttype": "User", "provider": self._provider},
            "userid",
        )
        if not isinstance(subject, str) or not SUBJECT.fullmatch(subject):
            raise NotSignedIn("Hesabınız kimlik sağlayıcıya bağlı değil")
        return Owner(user=user, subject=subject)


class FrappeOrganizationStore:
    """Writes the organization with Frappe's own permission checks."""

    def __init__(self, frappe_module=None, doctype: str = ORGANIZATION_DOCTYPE):
        self._frappe = _require_frappe(frappe_module)
        self._doctype = doctype

    def find(self, *, title: str, owner: Owner) -> dict | None:
        db = self._frappe.db
        # Lock the owner's user row so two parallel starts cannot both insert.
        lock_and_refresh(self._frappe, "User", owner.user)
        found = db.get_value(
            self._doctype,
            {"owner_subject": owner.subject, "owner_user": owner.user, "organization_name": title},
            ["name", "organization_name", "owner_subject", "owner_user", "free_monthly_users"],
            as_dict=True,
        )
        return dict(found) if found else None

    def insert(self, *, title: str, owner: Owner) -> dict | None:
        doc = self._frappe.get_doc(
            {
                "doctype": self._doctype,
                "organization_name": title,
                "owner_subject": owner.subject,
                "owner_user": owner.user,
            }
        )
        from .records import insert_record

        insert_record(doc)
        # Read the stored row back. Right after insert the document may still hold the
        # Int default as text ("10000"). The database holds the real value.
        name = doc.name
        if not isinstance(name, str) or not name:
            return None
        saved = self._frappe.db.get_value(
            self._doctype,
            {
                "name": name,
                "owner_subject": owner.subject,
                "owner_user": owner.user,
                "organization_name": title,
            },
            ["name", "organization_name", "owner_subject", "owner_user", "free_monthly_users"],
            as_dict=True,
        )
        if not saved or saved.get("name") != name:
            return None
        return dict(saved)


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def create_organization(**body):
    """Frappe endpoint: idpass_cloud.organizations.create_organization"""
    body.pop("cmd", None)
    try:
        return register_organization(
            body, session=FrappeSessionOwner(), store=FrappeOrganizationStore()
        )
    except NotSignedIn as error:
        _require_frappe(None).throw(str(error), _frappe.PermissionError)
    except OrganizationError as error:
        # Raising keeps Frappe's request transaction from committing a half-done write.
        _require_frappe(None).throw(str(error), error_type(_frappe, error))
