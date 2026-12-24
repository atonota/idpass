"""ID-143: Register an application under an organization.

Only a signed-in user who has Frappe write permission on the organization and is an
administrator member of it may register an application there. Both checks must pass.
The caller names the organization and the application. Everything else, including the
public client id, is made on the server. A public client has no secret, so no secret is
ever created or returned.

One organization cannot hold two applications with the same name in one environment. The
same name may exist once in "test" and once in "live" (ID-P225). Different organizations
may use the same name. Their client ids still differ because the id is random.

Standalone use: register_application() takes injected session, access, store and token.
Production use: the register() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import re
import secrets
import unicodedata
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
APPLICATION_DOCTYPE = "Idpass Application"
ADMIN_ROLE = "Admin"
ALLOWED_FIELDS = frozenset({"organization", "application_name", "environment"})
MAX_NAME_LENGTH = 140
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
CLIENT_ID_ATTEMPTS = 5


class ApplicationError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(ApplicationError):
    pass


class NotSignedIn(ApplicationError):
    pass


class PermissionDenied(ApplicationError):
    pass


class Conflict(ApplicationError):
    pass


class SaveFailed(ApplicationError):
    pass


def _default_token() -> str:
    return "idpass-" + secrets.token_hex(16)


def _clean_name(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidRequest("Uygulama adı geçersiz")
    name = unicodedata.normalize("NFC", value).strip()
    if not name or len(name) > MAX_NAME_LENGTH:
        raise InvalidRequest("Uygulama adı geçersiz")
    if any(unicodedata.category(ch).startswith("C") for ch in name):
        raise InvalidRequest("Uygulama adı geçersiz")
    return name


def name_key(name: str) -> str:
    """The comparison key that keeps "Portal" and "portal" from both existing."""
    return unicodedata.normalize("NFC", name.casefold())


def _clean_organization(value: object) -> str:
    if (
        not isinstance(value, str)
        or not ORGANIZATION_ID.fullmatch(value)
        or value != value.strip()
    ):
        raise InvalidRequest("Kurum numarası geçersiz")
    return value


def register_application(
    body: object, *, session, access, store, token=_default_token
) -> dict:
    """Create one public client under the named organization.

    session.current_user() -> str
    access.has_write_permission(user, organization) -> bool
    access.is_admin_member(user, organization) -> bool
    store.lock_organization(organization) -> bool       False when it does not exist
    store.has_application(organization, key, environment) -> bool
    store.client_id_taken(client_id) -> bool
    store.insert(organization=, application_name=, name_key=, client_id=) -> dict
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    environment = body.get("environment", "test")
    if environment not in ("test", "live"):
        raise InvalidRequest("Uygulama ortamı geçersiz")
    organization = _clean_organization(body.get("organization"))
    application_name = _clean_name(body.get("application_name"))
    key = name_key(application_name)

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
        # The lock keeps two parallel requests from both passing the name check.
        exists = store.lock_organization(organization) is True
        allowed = (
            exists
            and access.has_write_permission(user, organization) is True
            and access.is_admin_member(user, organization) is True
        )
    except BACKEND_ERRORS:
        raise denied from None
    # A missing organization and a foreign one get the same answer.
    if not allowed:
        raise denied

    try:
        duplicate = store.has_application(organization, key, environment)
    except BACKEND_ERRORS:
        raise SaveFailed("Uygulama kaydedilemedi") from None
    if duplicate is not False:
        raise Conflict("Bu kurumda aynı adla bir uygulama var")

    client_id = None
    for _ in range(CLIENT_ID_ATTEMPTS):
        candidate = token()
        if not isinstance(candidate, str) or not CLIENT_ID.fullmatch(candidate):
            raise SaveFailed("Uygulama kaydedilemedi")
        try:
            taken = store.client_id_taken(candidate)
        except BACKEND_ERRORS:
            raise SaveFailed("Uygulama kaydedilemedi") from None
        if taken is False:
            client_id = candidate
            break
    if client_id is None:
        raise SaveFailed("Uygulama kaydedilemedi")

    try:
        record = store.insert(
            organization=organization,
            application_name=application_name,
            name_key=key,
            client_id=client_id,
            environment=environment,
        )
    except BACKEND_ERRORS:
        raise SaveFailed("Uygulama kaydedilemedi") from None
    if (
        not isinstance(record, Mapping)
        or record.get("organization") != organization
        or record.get("application_name") != application_name
        or record.get("client_id") != client_id
    ):
        raise SaveFailed("Uygulama kaydedilemedi")

    return {
        "organization": organization,
        "application_name": application_name,
        "client_id": client_id,
        "public_client": True,
        "environment": environment,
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


class FrappeApplicationStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def lock_organization(self, organization: str) -> bool:
        # SELECT ... FOR UPDATE inside the request transaction.
        found = self._frappe.db.get_value(
            ORGANIZATION_DOCTYPE, organization, "name", for_update=True
        )
        return found == organization

    def has_application(self, organization: str, key: str, environment: str) -> bool:
        return bool(
            self._frappe.db.exists(
                APPLICATION_DOCTYPE,
                {"organization": organization, "name_key": key, "environment": environment},
            )
        )

    def client_id_taken(self, client_id: str) -> bool:
        return bool(
            self._frappe.db.exists(APPLICATION_DOCTYPE, {"client_id": client_id})
        )

    def insert(
        self, *, organization: str, application_name: str, name_key: str, client_id: str, environment: str
    ) -> dict:
        doc = self._frappe.get_doc(
            {
                "doctype": APPLICATION_DOCTYPE,
                "organization": organization,
                "application_name": application_name,
                "name_key": name_key,
                "client_id": client_id,
                "public_client": 1,
                "environment": environment,
            }
        )
        from .records import insert_record

        insert_record(doc)
        return {
            "organization": doc.get("organization"),
            "application_name": doc.get("application_name"),
            "client_id": doc.get("client_id"),
        }


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def register(**body):
    """Frappe endpoint: idpass_cloud.applications.register"""
    body.pop("cmd", None)
    try:
        return register_application(
            body,
            session=FrappeSessionUser(),
            access=FrappeOrganizationAccess(),
            store=FrappeApplicationStore(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        _require_frappe(None).throw(str(error), _frappe.PermissionError)
    except Conflict as error:
        _require_frappe(None).throw(str(error), _frappe.DuplicateEntryError)
    except ApplicationError as error:
        _require_frappe(None).throw(str(error), _frappe.ValidationError)
