"""ID-P222: the customer page for registering and listing applications.

Frappe serves this page at /idpass-apps and calls get_context() on every load. A guest is
sent to the login page first. The list comes from console.list_applications(), so the page
shows only the signed-in user's own organizations. The form posts to the existing
idpass_cloud.applications.register endpoint, which still checks the admin role. After a
save the browser reloads the page. The reload reads the list again on the server, so the
application number on the screen is the one stored on the server.
"""

from __future__ import annotations

from ... import console

no_cache = 1
ROUTE = "/idpass-apps"
REGISTER_URL = "/api/method/idpass_cloud.applications.register"


def get_context(context):
    f = console._require_frappe(None)
    try:
        session = console.FrappeSessionUser()
        session.current_user()
    except console.NotSignedIn:
        f.local.flags.redirect_location = "/login?redirect-to=" + ROUTE
        raise f.Redirect

    context.no_cache = 1
    context.title = "Uygulamalarım"
    context.register_url = REGISTER_URL
    context.csrf_token = f.sessions.get_csrf_token()
    context.read_error = None
    try:
        result = console.list_applications(
            {},
            session=session,
            access=console.FrappeConsoleAccess(),
            store=console.FrappeApplicationList(),
        )
    except console.NotSignedIn:
        f.local.flags.redirect_location = "/login?redirect-to=" + ROUTE
        raise f.Redirect
    except console.ConsoleError as error:
        # One bad row fails the whole read. Nothing from it is shown.
        context.organizations = []
        context.read_error = str(error)
        return context
    context.organizations = result["organizations"]
    return context
