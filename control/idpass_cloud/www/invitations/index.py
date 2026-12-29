"""Customer page /invitations: a person sees and accepts their own developer invitations.

The person comes from the signed-in Frappe session only. The page reads only the language and
the wish to use another account from the request, so nobody can ask for another person's invitations. Unknown fields have no effect, because the
link is forwarded by hand and mail tools may add fields to it. team.my_invitations() reads the list.

GET never writes. The accept form posts to the existing idpass_cloud.team.accept endpoint. After
that the right starts, and the same page shows the return addresses of the application. Its form
posts to the existing idpass_cloud.callbacks.add endpoint. The settings page /idpass-app-settings
stays closed to an invited developer, because it also changes the environment.
"""

from __future__ import annotations

import re

try:
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

try:  # Frappe site: the app package is importable as idpass_cloud.
    from idpass_cloud import invitation_texts as _texts, sign_in as _sign_in, team as _team
except ImportError:  # Repository tests import the app from the repository root.
    from control.idpass_cloud import invitation_texts as _texts, sign_in as _sign_in, team as _team

no_cache = 1
ROUTE = _team.INVITATIONS_ROUTE
ACCEPT_URL = "/api/method/idpass_cloud.team.accept"
ADDRESS_URL = "/api/method/idpass_cloud.callbacks.add"


def _asked_language(f):
    asked = f.form_dict.get("_lang")
    return asked if isinstance(asked, str) and asked in _texts.TEXTS else None


def _language(f) -> str:
    """The link decides first, then the person's own setting, then the browser.

    Frappe's own choice is no help: for a signed-in person it falls back to the site language.
    """
    asked = _asked_language(f)
    if asked:
        return asked
    known = f.db.get_value("User", f.session.user, "language") or getattr(
        getattr(f.request, "accept_languages", None), "best", None
    )
    if not known or known == "*":
        return "tr"
    return "tr" if re.split("[-_]", known.lower())[0] == "tr" else "en"


def get_context(context):
    f = _frappe
    if f is None:
        raise RuntimeError("Frappe bulunamadı")
    context.no_cache = 1
    context.lang = f.local.lang = _language(f)
    # Frappe has already copied its own choice for the <html lang> of the page.
    context.boot["lang"] = context.lang
    context.texts = texts = _texts.TEXTS[context.lang]
    if getattr(f.request, "method", "GET") not in ("GET", "HEAD"):
        f.throw(texts["bad_request"], f.ValidationError)

    asked = _asked_language(f)
    back = f"{ROUTE}?_lang={asked}" if asked else ROUTE
    if f.form_dict.get("_account") == "other":
        _sign_in.send_guest(f, back, context.lang, other_account=True)
    session = _team.FrappeSessionUser(f)
    try:
        context.account = session.current_user()
    except _team.NotSignedIn:
        _sign_in.send_guest(f, back, context.lang)

    context.title = texts["title"]
    context.script_texts = _texts.script_json(context.lang)
    context.waiting = []
    context.accepted = []
    context.read_error = None
    try:
        result = _team.my_invitations({}, session=session, store=_team.FrappeTeamStore(f))
    except _team.ReadFailed:
        context.read_error = texts["read_error"]
        return context
    context.waiting = result["waiting"]
    context.accepted = result["accepted"]

    sessions = getattr(f, "sessions", None)
    csrf_token = sessions.get_csrf_token() if sessions is not None else None
    if not isinstance(csrf_token, str) or not csrf_token.strip():
        f.throw(texts["no_session"], f.PermissionError)
    context.accept_url = ACCEPT_URL
    context.address_url = ADDRESS_URL
    context.csrf_token = csrf_token
    return context
