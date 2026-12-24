"""ID-P280 (IP-B68): customer panel page /idpass-disable for closing a selected application.

The page reads applications through console.list_applications() narrowed to organizations where
the signed-in user has Frappe read and write permission and is an administrator member. Each
listed application's disabled flag is read from FrappeApplicationStore so closed clients cannot
be selected again.

Submitting posts only the selected client_id with the session CSRF token to the existing
idpass_cloud.applications.disable endpoint, which disables the linked Keycloak client first and
marks the Frappe record disabled only after reading Keycloak back.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import applications as _applications, console as _console
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import applications as _applications, console as _console

no_cache = 1
ROUTE = "/idpass-disable"
LIST_URL = "/api/method/idpass_cloud.console.applications"
DISABLE_URL = "/api/method/idpass_cloud.applications.disable"


class _AdminConsoleAccess:
    """Restricts console.list_applications() to organizations the user administers and can write."""

    def __init__(self, console_access, admin_access):
        self._console = console_access
        self._admin = admin_access

    def member_organizations(self, user: str) -> list:
        return self._console.member_organizations(user)

    def can_read_organization(self, user: str, organization: str) -> bool:
        return (
            self._console.can_read_organization(user, organization) is True
            and self._admin.has_write_permission(user, organization) is True
            and self._admin.is_admin_member(user, organization) is True
        )


def disable_page(
    body: object = None,
    *,
    session,
    console_access,
    list_store,
    admin_access,
    app_store,
) -> dict:
    """Build the /idpass-disable view model for the signed-in organization administrator."""
    listed = _console.list_applications(
        {} if body is None else body,
        session=session,
        access=_AdminConsoleAccess(console_access, admin_access),
        store=list_store,
    )
    failed = _console.ReadFailed("Uygulamalar okunamadı")
    organizations = []
    has_open = False
    for group in listed["organizations"]:
        organization = group["organization"]
        items = []
        for app in group["applications"]:
            client_id = app["client_id"]
            try:
                record = app_store.get_application(client_id)
            except _applications.BACKEND_ERRORS:
                raise failed from None
            if (
                not isinstance(record, Mapping)
                or record.get("organization") != organization
                or record.get("client_id") != client_id
                or record.get("application_name") != app["application_name"]
                or record.get("environment") != app["environment"]
                or record.get("public_client") not in (True, 1)
                or record.get("disabled") not in (0, 1, None)
            ):
                raise failed
            is_disabled = bool(record.get("disabled"))
            if not is_disabled:
                has_open = True
            items.append({
                "client_id": client_id,
                "application_name": app["application_name"],
                "environment": app["environment"],
                "disabled": is_disabled,
            })
        organizations.append({"organization": organization, "applications": items})
    return {"organizations": organizations, "has_open_applications": has_open}


def submit_disable(
    body: object,
    *,
    csrf_token: object,
    expected_csrf: object,
    session,
    access,
    store,
    keycloak=None,
) -> dict:
    """Verify the session CSRF token and close the selected application via disable_application()."""
    if (
        not isinstance(csrf_token, str)
        or not isinstance(expected_csrf, str)
        or not expected_csrf.strip()
        or not hmac.compare_digest(csrf_token, expected_csrf)
    ):
        raise _applications.PermissionDenied("İstek doğrulanamadı")
    return _applications.disable_application(
        body, session=session, access=access, store=store, keycloak=keycloak
    )


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    method = getattr(getattr(f, "request", None), "method", "GET")
    if method not in ("GET", "HEAD"):
        f.throw("İstek geçersiz", f.ValidationError)
        return context
    raw_form = getattr(f, "form_dict", None)
    if raw_form is None:
        body = {}
    elif isinstance(raw_form, Mapping):
        body = dict(raw_form)
    else:
        f.throw("İstek geçersiz", f.ValidationError)
        return context

    try:
        page_data = disable_page(
            body,
            session=_console.FrappeSessionUser(f),
            console_access=_console.FrappeConsoleAccess(f),
            list_store=_console.FrappeApplicationList(f),
            admin_access=_applications.FrappeOrganizationAccess(f),
            app_store=_applications.FrappeApplicationStore(f),
        )
    except (_console.NotSignedIn, _console.PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
        return context
    except _console.ConsoleError as error:
        f.throw(str(error), f.ValidationError)
        return context

    sessions = getattr(f, "sessions", None)
    csrf_token = sessions.get_csrf_token() if sessions is not None else None
    if not isinstance(csrf_token, str) or not csrf_token.strip():
        f.throw("Oturum doğrulanamadı", f.PermissionError)
        return context

    context.title = "Uygulamayı kapat"
    context.list_url = LIST_URL
    context.disable_url = DISABLE_URL
    context.csrf_token = csrf_token
    context.organizations = page_data["organizations"]
    context.has_open_applications = page_data["has_open_applications"]
    return context
