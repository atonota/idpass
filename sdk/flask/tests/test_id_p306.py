"""IP-P11: the Flask example against a real Keycloak, using only the session cookie.

Run against an isolated Keycloak started from this repository's Dockerfile:

    IDPASS_P306_KEYCLOAK=https://localhost:18443 \
    IDPASS_P306_ADMIN_USER=... IDPASS_P306_ADMIN_PASSWORD=... \
    REQUESTS_CA_BUNDLE=/path/to/keycloak-cert.pem \
    python -m pytest -q sdk/flask/tests/test_id_p306.py

The test creates a throwaway realm, client and user, and deletes the realm at the end.
Without these variables the test is skipped and proves nothing.
"""

import html
import os
import re
from secrets import token_urlsafe
from urllib.parse import urlsplit

import pytest
import requests
from cachelib import SimpleCache
from flask import Flask, session

from sdk.flask.login import install_idpass

KEYCLOAK = os.environ.get("IDPASS_P306_KEYCLOAK", "")
ADMIN_USER = os.environ.get("IDPASS_P306_ADMIN_USER", "")
ADMIN_PASSWORD = os.environ.get("IDPASS_P306_ADMIN_PASSWORD", "")
CALLBACK = "https://testserver/idpass/callback"

pytestmark = pytest.mark.skipif(
    not (KEYCLOAK and ADMIN_USER and ADMIN_PASSWORD),
    reason="Set IDPASS_P306_KEYCLOAK and admin credentials of an isolated Keycloak",
)


@pytest.fixture(scope="module")
def realm():
    token = requests.post(
        KEYCLOAK + "/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": ADMIN_USER,
            "password": ADMIN_PASSWORD,
        },
        timeout=10,
    )
    token.raise_for_status()
    admin = requests.Session()
    admin.headers["Authorization"] = "Bearer " + token.json()["access_token"]
    name = "p306-" + token_urlsafe(6).lower().replace("_", "x").replace("-", "x")
    base = KEYCLOAK + "/admin/realms"
    admin.post(base, json={"realm": name, "enabled": True}, timeout=10).raise_for_status()
    try:
        admin.post(
            f"{base}/{name}/clients",
            json={
                "clientId": "flask-p306",
                "publicClient": False,
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": [CALLBACK],
                "attributes": {"pkce.code.challenge.method": "S256"},
            },
            timeout=10,
        ).raise_for_status()
        client = admin.get(
            f"{base}/{name}/clients", params={"clientId": "flask-p306"}, timeout=10
        ).json()[0]
        secret = admin.get(f"{base}/{name}/clients/{client['id']}/client-secret", timeout=10)
        password = token_urlsafe(24)
        admin.post(
            f"{base}/{name}/users",
            json={
                "username": "p306-person",
                "email": "p306-person@example.test",
                "firstName": "Deneme",
                "lastName": "Kisi",
                "emailVerified": True,
                "enabled": True,
                "credentials": [{"type": "password", "value": password, "temporary": False}],
            },
            timeout=10,
        ).raise_for_status()
        user = admin.get(
            f"{base}/{name}/users", params={"username": "p306-person", "exact": "true"}, timeout=10
        ).json()[0]
        yield {
            "issuer": f"{KEYCLOAK}/realms/{name}",
            "secret": secret.json()["value"],
            "password": password,
            "sub": user["id"],
        }
    finally:
        admin.delete(f"{base}/{name}", timeout=10)


@pytest.fixture
def app(realm):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=token_urlsafe(48),
        SERVER_NAME="testserver",
        PREFERRED_URL_SCHEME="https",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    install_idpass(
        app,
        issuer=realm["issuer"],
        client_id="flask-p306",
        client_secret=realm["secret"],
        callback_url=CALLBACK,
        transaction_cache=SimpleCache(),
    )

    @app.get("/account")
    def account():
        person = session.get("idpass")
        if not person:
            return "", 401
        return {"sub": person["sub"]}

    return app


def keycloak_form(browser, location):
    page = browser.get(location, timeout=10)
    assert page.status_code == 200
    match = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page.text)
    assert match, "Keycloak did not show its login form"
    return html.unescape(match.group(1))


def sign_in(app, realm):
    """Run the real browser flow and return the Flask session cookie value."""
    flask_browser = app.test_client()
    start = flask_browser.get("/idpass/login")
    assert start.status_code == 302
    keycloak_browser = requests.Session()
    action = keycloak_form(keycloak_browser, start.headers["Location"])
    answer = keycloak_browser.post(
        action,
        data={"username": "p306-person", "password": realm["password"]},
        allow_redirects=False,
        timeout=10,
    )
    assert answer.status_code == 302
    back = urlsplit(answer.headers["Location"])
    assert f"{back.scheme}://{back.netloc}{back.path}" == CALLBACK
    done = flask_browser.get(back.path + "?" + back.query)
    assert done.status_code == 302
    assert done.headers["Location"] == "/"
    cookie = flask_browser.get_cookie("session", domain="testserver")
    assert cookie and cookie.secure and cookie.http_only
    assert cookie.same_site == "Lax"
    return cookie.value, keycloak_browser


def test_id_p306_a_separate_request_opens_protected_page(app, realm):
    cookie, _ = sign_in(app, realm)

    # A new request that carries only the session cookie, nothing else.
    later = app.test_client()
    later.set_cookie("session", cookie, domain="testserver", secure=True)
    response = later.get("/account")
    assert response.status_code == 200
    assert response.json == {"sub": realm["sub"]}


def test_id_p306_b_other_browser_does_not_inherit_the_session(app, realm):
    cookie, first_keycloak_browser = sign_in(app, realm)

    other = app.test_client()
    assert other.get("/account").status_code == 401
    forged = app.test_client()
    forged.set_cookie("session", cookie[:-4] + "AAAA", domain="testserver", secure=True)
    assert forged.get("/account").status_code == 401

    # The other browser has no Keycloak cookie either, so Keycloak asks again.
    start = other.get("/idpass/login")
    assert start.status_code == 302
    keycloak_form(requests.Session(), start.headers["Location"])
    assert other.get("/account").status_code == 401

    # The first browser keeps its own Keycloak session.
    again = app.test_client().get("/idpass/login")
    signed_in = first_keycloak_browser.get(
        again.headers["Location"], allow_redirects=False, timeout=10
    )
    assert signed_in.status_code == 302
    assert signed_in.headers["Location"].startswith(CALLBACK + "?")
