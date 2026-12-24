"""ID-P305 (IP-P10): a clean Django project that uses sdk/django against a real Keycloak.

The Node test copies this file and sdk/django into a throwaway Python container.
Values arrive through the environment. Passwords and session values are never printed.
"""

import html
import json
import re
from os import environ
from secrets import token_urlsafe
from urllib.parse import urljoin, urlsplit

import django
import requests
from django.conf import settings

ISSUER = environ["IDPASS_P305_ISSUER"]
APP_HOST = "app.idpass.test"
PROFILES = json.loads(environ["IDPASS_P305_PROFILES"])


def find_user(issuer, subject):
    from django.contrib.auth import get_user_model

    name = PROFILES.get(subject) if issuer == ISSUER else None
    return get_user_model().objects.filter(username=name).first() if name else None


from sdk.django.config import idpass_settings  # noqa: E402

settings.configure(
    SECRET_KEY=token_urlsafe(48),
    ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=[APP_HOST],
    LOGIN_REDIRECT_URL="/profile",
    DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    INSTALLED_APPS=[
        "django.contrib.auth",
        "django.contrib.contenttypes",
        "django.contrib.sessions",
    ],
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.middleware.csrf.CsrfViewMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
    ],
    **idpass_settings(
        issuer=ISSUER,
        client_id=environ["IDPASS_P305_CLIENT"],
        client_secret=environ["IDPASS_P305_SECRET"],
        callback_url=f"https://{APP_HOST}/idpass/callback",
        find_user=find_user,
    ),
)
django.setup()

from django.contrib.auth import get_user_model  # noqa: E402
from django.contrib.auth.views import LogoutView  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.test import Client  # noqa: E402
from django.urls import include, path  # noqa: E402


def page(request):
    if not request.user.is_authenticated:
        return HttpResponse(status=401)
    return HttpResponse(request.user.get_username())


urlpatterns = [
    path("", include("sdk.django.login")),
    path("profile", page),
    path("second", page),
    path("logout", LogoutView.as_view(next_page="/profile")),
]


def keycloak_return(auth_url, name, password):
    """Fill the real Keycloak sign-in form. Return the callback path or None."""
    browser = requests.Session()
    form = browser.get(auth_url, timeout=30)
    form.raise_for_status()
    action = re.search(r'id="kc-form-login"[^>]*action="([^"]+)"', form.text) or re.search(
        r'<form[^>]*action="([^"]+)"', form.text
    )
    if not action:
        raise RuntimeError("Keycloak sign-in form not found")
    sent = browser.post(
        urljoin(form.url, html.unescape(action.group(1))),
        data={"username": name, "password": password, "credentialId": ""},
        allow_redirects=False,
        timeout=30,
    )
    target = sent.headers.get("Location", "")
    if sent.status_code in (302, 303) and target.startswith(f"https://{APP_HOST}/idpass/callback?"):
        url = urlsplit(target)
        return f"{url.path}?{url.query}"
    return None


def journey(name, password):
    client = Client(HTTP_HOST=APP_HOST)
    result = {"before": client.get("/profile", secure=True).status_code}
    start = client.get("/idpass/login", secure=True)
    result["login"] = start.status_code
    back = keycloak_return(start["Location"], name, password)
    result["keycloak"] = "returned" if back else "stayed"
    if not back:
        return client, result, None
    done = client.get(back, secure=True)
    result["callback"] = done.status_code
    result["callbackTarget"] = done.get("Location")
    for step in ("profile", "second"):
        seen = client.get("/" + step, secure=True)
        result[step + "Status"] = seen.status_code
        result[step] = seen.content.decode() if seen.status_code == 200 else None
    return client, result, back


def main():
    call_command("migrate", verbosity=0)
    for name in PROFILES.values():
        get_user_model().objects.create_user(username=name)

    report = {}
    alice, report["alice"], alice_return = journey("alice", environ["IDPASS_P305_ALICE"])
    _, report["bob"], _ = journey("bob", environ["IDPASS_P305_BOB"])
    _, report["carol"], _ = journey("carol", environ["IDPASS_P305_CAROL"])
    _, wrong, _ = journey("alice", "wrong-" + token_urlsafe(8))
    report["wrongPassword"] = wrong

    # Alice logs out. Then the saved cookie and the used return link are tried again.
    old = alice.cookies[settings.SESSION_COOKIE_NAME].value
    out = alice.post("/logout", secure=True)
    report["logout"] = out.status_code
    report["logoutTarget"] = out.get("Location")
    report["afterLogout"] = alice.get("/profile", secure=True).status_code
    alice.cookies[settings.SESSION_COOKIE_NAME] = old
    report["oldCookieRestored"] = alice.cookies[settings.SESSION_COOKIE_NAME].value == old
    report["oldCookie"] = alice.get("/profile", secure=True).status_code
    report["oldCookieSecond"] = alice.get("/second", secure=True).status_code
    report["replayReturn"] = alice.get(alice_return, secure=True).status_code
    report["afterReplay"] = alice.get("/profile", secure=True).status_code
    report["django"] = django.get_version()
    print("ID-P305 " + json.dumps(report), flush=True)


if __name__ == "__main__":
    main()
