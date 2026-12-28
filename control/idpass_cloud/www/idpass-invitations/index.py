"""Customer page /idpass-invitations: a person sees and accepts their own developer invitations.

The person comes from the signed-in Frappe session only. The page reads no field from the request,
so nobody can ask for another person's invitations. Unknown fields have no effect, because the link
is forwarded by hand and mail tools may add fields to it. team.my_invitations() reads the list.

GET never writes. The accept form posts to the existing idpass_cloud.team.accept endpoint. After
that the right starts, and the same page shows the return addresses of the application. Its form
posts to the existing idpass_cloud.callbacks.add endpoint. The settings page /idpass-app-settings
stays closed to an invited developer, because it also changes the environment.
"""

from __future__ import annotations

from urllib.parse import quote

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import team as _team
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import team as _team

no_cache = 1
ROUTE = "/idpass-invitations"
ACCEPT_URL = "/api/method/idpass_cloud.team.accept"
ADDRESS_URL = "/api/method/idpass_cloud.callbacks.add"


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    if getattr(getattr(f, "request", None), "method", "GET") not in ("GET", "HEAD"):
        f.throw("İstek geçersiz", f.ValidationError)

    session = _team.FrappeSessionUser(f)
    try:
        context.account = session.current_user()
    except _team.NotSignedIn:
        f.local.flags.redirect_location = "/login?redirect-to=" + quote(ROUTE, safe="")
        raise f.Redirect from None

    context.title = "Davetlerim"
    context.waiting = []
    context.accepted = []
    context.read_error = None
    try:
        result = _team.my_invitations({}, session=session, store=_team.FrappeTeamStore(f))
    except _team.ReadFailed as error:
        context.read_error = str(error)
        return context
    context.waiting = result["waiting"]
    context.accepted = result["accepted"]

    sessions = getattr(f, "sessions", None)
    csrf_token = sessions.get_csrf_token() if sessions is not None else None
    if not isinstance(csrf_token, str) or not csrf_token.strip():
        f.throw("Oturum doğrulanamadı", f.PermissionError)
    context.accept_url = ACCEPT_URL
    context.address_url = ADDRESS_URL
    context.csrf_token = csrf_token
    return context
