"""ID-P272 (IP-B60): customer settings page /idpass-app-settings for one application.

The main list /idpass-apps only registers applications. This separate page lets an
organization owner manage one application's return addresses and environment.

Without a client_id the page lists the signed-in user's own applications to choose from. With
a client_id it reads the application through the existing applications.get_application()
check. That check needs read permission and an administrator membership in the application's
organization. System Manager is neither needed nor enough. Another organization's owner and an
ordinary member get a permission error, so nothing about the application is shown. The
picker lists only organizations where the user passes the same check. A closed application
and a member without write permission see the settings without a form.

The form posts to the existing idpass_cloud.applications.set_environment endpoint. That
endpoint checks a new return address with callbacks.validate_redirect_uri(), keeps the saved
addresses and refuses to move a live application back to test (ID-146). After a save the
browser reloads this page, so the screen always shows the choice stored on the server.
"""

from __future__ import annotations

from collections.abc import Mapping
from urllib.parse import quote

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import applications as _applications, console as _console
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import applications as _applications, console as _console

no_cache = 1
ROUTE = "/idpass-app-settings"
SET_URL = "/api/method/idpass_cloud.applications.set_environment"
FORM_FIELDS = frozenset({"client_id"})


def _login_redirect(f, client_id):
    target = ROUTE if client_id is None else f"{ROUTE}?client_id={client_id}"
    f.local.flags.redirect_location = "/login?redirect-to=" + quote(target, safe="")
    raise f.Redirect


def _read_form(f) -> dict:
    raw_form = getattr(f, "form_dict", None)
    if raw_form is None:
        return {}
    if not isinstance(raw_form, Mapping):
        f.throw("İstek geçersiz", f.ValidationError)
    body = dict(raw_form)
    body.pop("cmd", None)
    if set(body) - FORM_FIELDS:
        f.throw("İstekte izin verilmeyen alan var", f.ValidationError)
    return body


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    method = getattr(getattr(f, "request", None), "method", "GET")
    if method not in ("GET", "HEAD"):
        f.throw("İstek geçersiz", f.ValidationError)
    body = _read_form(f)
    client_id = body.get("client_id")
    if client_id is not None:
        try:
            client_id = _applications._clean_client_id(client_id)
        except _applications.InvalidRequest as error:
            f.throw(str(error), f.ValidationError)

    session = _applications.FrappeSessionUser(f)
    try:
        session.current_user()
    except _applications.NotSignedIn:
        _login_redirect(f, client_id)

    context.title = "Uygulama ayarları"
    context.settings_route = ROUTE
    context.application = None
    context.applications = []
    context.can_edit = False
    user = session.current_user()
    access = _applications.FrappeOrganizationAccess(f)
    store = _applications.FrappeApplicationStore(f)

    if client_id is None:
        try:
            result = _console.list_applications(
                {},
                session=_console.FrappeSessionUser(f),
                access=_console.FrappeConsoleAccess(f),
                store=_console.FrappeApplicationList(f),
            )
        except _console.NotSignedIn:
            _login_redirect(f, None)
        except _console.PermissionDenied as error:
            f.throw(str(error), f.PermissionError)
        except _console.ConsoleError as error:
            f.throw(str(error), f.ValidationError)
        # Only organizations the user may manage, the same check as the detail view.
        picked = []
        for org in result["organizations"]:
            organization = org["organization"]
            if not (
                access.has_read_permission(user, organization)
                and access.is_admin_member(user, organization)
            ):
                continue
            for app in org["applications"]:
                record = store.get_application(app["client_id"]) or {}
                picked.append(
                    {"organization": organization, **app, "disabled": bool(record.get("disabled"))}
                )
        context.applications = picked
        return context

    try:
        context.application = _applications.get_application(
            {"client_id": client_id},
            session=session,
            access=access,
            store=store,
        )
    except _applications.NotSignedIn:
        _login_redirect(f, client_id)
    except _applications.PermissionDenied as error:
        f.throw(str(error), f.PermissionError)
    except _applications.ApplicationError as error:
        f.throw(str(error), f.ValidationError)

    # A closed application (ID-P280) or a read-only admin gets no form. The endpoint needs write.
    record = store.get_application(client_id) or {}
    context.disabled = bool(record.get("disabled"))
    context.can_edit = not context.disabled and access.has_write_permission(
        user, context.application["organization"]
    )

    sessions = getattr(f, "sessions", None)
    csrf_token = sessions.get_csrf_token() if sessions is not None else None
    if not isinstance(csrf_token, str) or not csrf_token.strip():
        f.throw("Oturum doğrulanamadı", f.PermissionError)
    context.set_url = SET_URL
    context.csrf_token = csrf_token
    return context
