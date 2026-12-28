"""ID-206: List only the signed-in user's own applications in the panel.

The organizations come from the signed-in Frappe session on the server: the user's memberships
with Frappe read permission. A request may name an organization only to narrow the list to one
of these. Naming another organization gets the same refusal as a missing one. Its applications
are never read, so neither its names nor its count can leak.

The store is asked only for the allowed organizations. Each returned row is checked again. One
foreign row makes the whole answer fail, so a store fault can never show another customer.

Each item shows only the environment and the public client id. Keys and roles are not shown
or changed here.

Standalone use: list_applications() takes injected session, access and store.
Production use: the applications() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from .outage import error_type
from .team import INVITATIONS_ROUTE

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

if _frappe is None:
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
MEMBER_DOCTYPE = "Idpass Organization Member"
APPLICATION_DOCTYPE = "Idpass Application"
ENVIRONMENTS = ("test", "live")
ALLOWED_FIELDS = frozenset({"organization"})
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
MAX_NAME_LENGTH = 140


class ConsoleError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(ConsoleError):
    pass


class NotSignedIn(ConsoleError):
    pass


class PermissionDenied(ConsoleError):
    pass


class ReadFailed(ConsoleError):
    temporary = True


def _clean_row(row: object, allowed: set) -> dict:
    failed = ReadFailed("Uygulamalar okunamadı")
    if not isinstance(row, Mapping):
        raise failed
    organization = row.get("organization")
    if organization not in allowed:
        # Never filtered away quietly. A foreign row means the read is not trusted at all.
        raise failed
    client_id = row.get("client_id")
    name = row.get("application_name")
    environment = row.get("environment")
    if (
        not isinstance(client_id, str)
        or not CLIENT_ID.fullmatch(client_id)
        or not isinstance(name, str)
        or not 0 < len(name) <= MAX_NAME_LENGTH
        or environment not in ENVIRONMENTS
    ):
        raise failed
    return {
        "organization": organization,
        "client_id": client_id,
        "application_name": name,
        "environment": environment,
    }


def list_applications(body: object, *, session, access, store) -> dict:
    """Return the applications of the session user's own organizations.

    session.current_user() -> str
    access.member_organizations(user) -> list[str]
    access.can_read_organization(user, organization) -> bool
    store.applications_of(organizations: list[str]) -> list[{organization, client_id,
                                                             application_name, environment}]
    """
    if body is None:
        body = {}
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    requested = body.get("organization")
    if requested is not None and (not isinstance(requested, str) or not ORGANIZATION_ID.fullmatch(requested)):
        raise InvalidRequest("Kurum numarası geçersiz")

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Bu kurumun uygulamalarını göremezsiniz")
    try:
        memberships = access.member_organizations(user)
    except BACKEND_ERRORS:
        raise ReadFailed("Uygulamalar okunamadı") from None
    if not isinstance(memberships, (list, tuple)) or not all(
        isinstance(m, str) and ORGANIZATION_ID.fullmatch(m) for m in memberships
    ):
        raise ReadFailed("Uygulamalar okunamadı")

    candidates = sorted(set(memberships))
    if requested is not None:
        # Checked before any read. A foreign or missing organization gets the same answer.
        if requested not in candidates:
            raise denied
        candidates = [requested]

    allowed = []
    for organization in candidates:
        try:
            ok = access.can_read_organization(user, organization) is True
        except BACKEND_ERRORS:
            ok = False
        if ok:
            allowed.append(organization)
    if requested is not None and not allowed:
        raise denied

    groups = {organization: [] for organization in allowed}
    if allowed:
        try:
            rows = store.applications_of(list(allowed))
        except BACKEND_ERRORS:
            raise ReadFailed("Uygulamalar okunamadı") from None
        if not isinstance(rows, (list, tuple)):
            raise ReadFailed("Uygulamalar okunamadı")
        seen = set()
        for row in rows:
            item = _clean_row(row, set(allowed))
            if item["client_id"] in seen:
                raise ReadFailed("Uygulamalar okunamadı")
            seen.add(item["client_id"])
            groups[item["organization"]].append(
                {k: item[k] for k in ("client_id", "application_name", "environment")}
            )

    return {
        "organizations": [
            {
                "organization": organization,
                "applications": sorted(groups[organization], key=lambda a: (a["application_name"], a["client_id"])),
            }
            for organization in allowed
        ]
    }


def list_organizations(body: object, *, session, access, store) -> dict:
    """Return the session user's own organizations with their visible names.

    A panel shows `invitation_path` after the address of this site, so it need not know the path.

    access is the same as in list_applications().
    store.organizations_of(names: list[str]) -> list[{name, organization_name, owner_user}]
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if body:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    failed = ReadFailed("Kurumlar okunamadı")
    try:
        allowed = [
            name
            for name in sorted(set(access.member_organizations(user)))
            if access.can_read_organization(user, name) is True
        ]
        rows = store.organizations_of(allowed) if allowed else []
    except BACKEND_ERRORS:
        raise failed from None
    found = {}
    for row in rows:
        title = row.get("organization_name") if isinstance(row, Mapping) else None
        # One foreign or broken row means the read is not trusted at all.
        if not isinstance(title, str) or not title or row.get("name") not in allowed:
            raise failed
        found[row["name"]] = {
            "organization": row["name"],
            "organization_name": title,
            "can_manage": row.get("owner_user") == user,
        }
    if len(found) != len(allowed):
        raise failed
    return {
        "organizations": sorted(found.values(), key=lambda o: (o["organization_name"], o["organization"])),
        "invitation_path": INVITATIONS_ROUTE,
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


class FrappeConsoleAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def member_organizations(self, user: str) -> list:
        return list(self._frappe.get_all(MEMBER_DOCTYPE, filters={"user": user}, pluck="organization"))

    def can_read_organization(self, user: str, organization: str) -> bool:
        return bool(self._frappe.has_permission(ORGANIZATION_DOCTYPE, ptype="read", doc=organization, user=user))


class FrappeApplicationList:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def applications_of(self, organizations: list) -> list:
        if not organizations:
            return []
        return list(self._frappe.get_all(
            APPLICATION_DOCTYPE,
            filters={"organization": ["in", list(organizations)]},
            fields=["organization", "client_id", "application_name", "environment"],
        ))


class FrappeOrganizationList:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def organizations_of(self, names: list) -> list:
        return list(self._frappe.get_all(
            ORGANIZATION_DOCTYPE,
            filters={"name": ["in", list(names)]},
            fields=["name", "organization_name", "owner_user"],
        ))


def _get_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["GET"])(fn)


def _call(fn, body, store):
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return fn(body, session=FrappeSessionUser(), access=FrappeConsoleAccess(), store=store)
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except ConsoleError as error:
        f.throw(str(error), error_type(f, error))


@_get_endpoint
def organizations(**body):
    """Frappe endpoint: idpass_cloud.console.organizations"""
    return _call(list_organizations, body, FrappeOrganizationList())


@_get_endpoint
def applications(**body):
    """Frappe endpoint: idpass_cloud.console.applications"""
    return _call(list_applications, body, FrappeApplicationList())
