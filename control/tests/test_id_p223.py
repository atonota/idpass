"""ID-P223 (IP-B11): after a real login, Keycloak returns only to the address saved in the panel.

The panel code saves one exact return address (callbacks.add_redirect_uri) and pushes it to the
Keycloak client (client_sync.sync_application with the real KeycloakClientAdmin). Then a real
browser-style login runs against Keycloak: the login form is opened, the password is sent and the
authorization code is exchanged with PKCE. A different return address must be refused by Keycloak,
also while the person is already signed in.

Only a local trial Keycloak on a loopback address is used. Each run makes its own realm, its own
trial user and deletes the realm at the end. Without the settings below the test is skipped and
nothing is reported as verified.

IDPASS_P223_KEYCLOAK          loopback address, for example http://127.0.0.1:18223
IDPASS_P223_ADMIN_USER        admin of that trial server only
IDPASS_P223_ADMIN_PASSWORD    password of that admin
"""

import base64
import hashlib
import html
import http.cookiejar
import json
import os
import pathlib
import re
import secrets
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.callbacks import add_redirect_uri
from control.idpass_cloud.client_sync import (
    KeycloakClientAdmin,
    _registered_redirect,
    sync_application,
)

BASE = (os.environ.get("IDPASS_P223_KEYCLOAK") or "").rstrip("/")
ADMIN_USER = os.environ.get("IDPASS_P223_ADMIN_USER") or ""
ADMIN_PASSWORD = os.environ.get("IDPASS_P223_ADMIN_PASSWORD") or ""


def _loopback(url):
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and parts.hostname in ("127.0.0.1", "localhost", "::1")


LIVE = bool(BASE and ADMIN_USER and ADMIN_PASSWORD and _loopback(BASE))
SKIP = "IDPASS_P223_KEYCLOAK yerel deneme adresi verilmedi. Canlı giriş denenmedi."

OWNER = "sahip@ada.example"
SAVED = "https://ada.example/geri"
# Each differs from the saved address. Keycloak must refuse every one of them.
OTHERS = [
    "https://baska.example/geri",
    "https://ada.example/geri/baska",
    "https://ada.example/geri2",
    "https://ada.example/geri/",
    "https://ada.example.baska.example/geri",
    "https://ada.example:8443/geri",
    "http://ada.example/geri",
    "https://ADA.example/geri",
    "https://ada.example/GERI",
    "https://ada.example/geri/../baska",
    "https://ada.example/geri#baska",
    "https://ada.example@baska.example/geri",
]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body


class _LoopbackPolicy(http.cookiejar.DefaultCookiePolicy):
    """Keycloak marks its cookies Secure. A browser keeps them on loopback http too, so do the same."""

    def return_ok_secure(self, cookie, request):
        return _loopback(request.full_url) or super().return_ok_secure(cookie, request)


class Browser:
    """A cookie-keeping client that never follows a redirect, so every hop can be checked."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar(_LoopbackPolicy())
        self._open = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect
        ).open

    def send(self, url, form=None, headers=None, method=None, data=None):
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers = {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})}
        elif data is not None:
            body = json.dumps(data).encode()
            headers = {"Content-Type": "application/json", **(headers or {})}
        request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
        try:
            with self._open(request, timeout=20) as response:
                return Response(response.status, response.headers, response.read().decode())
        except urllib.error.HTTPError as error:
            return Response(error.code, error.headers, error.read().decode(errors="replace"))


class TrialRealm:
    """One throwaway realm with a panel admin client and one trial person."""

    def __init__(self):
        self.http = Browser()
        self.realm = "p223-" + secrets.token_hex(6)
        self.username = "deneme-" + secrets.token_hex(4)
        self.password = secrets.token_urlsafe(18)
        self.panel_client = "p223-panel"
        self.panel_secret = None

    def _token(self):
        answer = self.http.send(
            BASE + "/realms/master/protocol/openid-connect/token",
            {"grant_type": "password", "client_id": "admin-cli",
             "username": ADMIN_USER, "password": ADMIN_PASSWORD},
        )
        assert answer.status == 200, answer.status
        return json.loads(answer.body)["access_token"]

    def admin(self, method, path, body=None):
        headers = {"Authorization": "Bearer " + self._token(), "Accept": "application/json"}
        return self.http.send(BASE + "/admin/realms" + path, None, headers, method, data=body)

    def create(self):
        created = self.admin("POST", "", {"realm": self.realm, "enabled": True})
        assert created.status == 201, created.status
        r = "/" + self.realm
        made = self.admin("POST", r + "/clients", {
            "clientId": self.panel_client, "enabled": True, "publicClient": False,
            "serviceAccountsEnabled": True, "standardFlowEnabled": False,
            "directAccessGrantsEnabled": False,
        })
        assert made.status == 201, made.status
        panel_id = made.headers["Location"].rsplit("/", 1)[1]
        secret = self.admin("GET", f"{r}/clients/{panel_id}/client-secret")
        self.panel_secret = json.loads(secret.body)["value"]
        # The operator links Keycloak's built-in admin API scope to the panel's admin client.
        scopes = json.loads(self.admin("GET", r + "/client-scopes").body)
        scope_id = next(item["id"] for item in scopes if item["name"] == "kc-admin-api")
        linked = self.admin("PUT", f"{r}/clients/{panel_id}/optional-client-scopes/{scope_id}")
        assert linked.status == 204, linked.status
        account = json.loads(self.admin("GET", f"{r}/clients/{panel_id}/service-account-user").body)
        management = json.loads(self.admin("GET", f"{r}/clients?clientId=realm-management").body)[0]
        roles = [
            json.loads(self.admin("GET", f"{r}/clients/{management['id']}/roles/{name}").body)
            for name in ("manage-clients", "view-clients")
        ]
        granted = self.admin(
            "POST", f"{r}/users/{account['id']}/role-mappings/clients/{management['id']}", roles
        )
        assert granted.status == 204, granted.status
        person = self.admin("POST", r + "/users", {
            "username": self.username, "enabled": True, "emailVerified": True,
            "email": self.username + "@deneme.example", "firstName": "Deneme", "lastName": "Kisi",
            "credentials": [{"type": "password", "value": self.password, "temporary": False}],
        })
        assert person.status == 201, person.status

    def delete(self):
        self.admin("DELETE", "/" + self.realm)

    def client(self, client_id):
        found = self.admin("GET", f"/{self.realm}/clients?clientId={client_id}")
        return json.loads(found.body)


class MemoryPanel:
    """The panel's saved records for one application, kept only in memory for this run."""

    def __init__(self, client_id):
        self.client_id = client_id
        self.redirects = {client_id: []}
        self.keycloak_id = None

    def current_user(self):
        return OWNER

    def can_manage_application(self, user, client_id):
        return user == OWNER and client_id == self.client_id

    def lock_application(self, client_id):
        return client_id in self.redirects

    def is_disabled(self, client_id):
        return False

    def list_redirects(self, client_id):
        return list(self.redirects[client_id])

    def add_redirect(self, client_id, uri):
        self.redirects[client_id].append(uri)

    def get_application(self, client_id):
        return {
            "client_id": client_id,
            "application_name": "Ada deneme",
            "public_client": 1,
            "keycloak_id": self.keycloak_id,
            "redirect_uris": list(self.redirects[client_id]),
        }

    def mark_synced(self, client_id, keycloak_id):
        self.keycloak_id = keycloak_id


def _pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    return verifier, challenge.decode()


class _Answer:
    def __init__(self, status, body):
        self.status = status
        self._body = json.dumps(body).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class AdminScopeTest(unittest.TestCase):
    """Runs without a server. Keycloak 26.8 answers 401 to admin calls without this scope."""

    def test_admin_token_asks_for_the_admin_api_scope(self):
        sent = []

        class Opener:
            def open(self, request, timeout=None):
                sent.append(request)
                if len(sent) == 1:
                    return _Answer(200, {"access_token": "t"})
                return _Answer(200, [])

        admin = KeycloakClientAdmin("https://id.example", "idpass", "idpass-admin", "s", opener=Opener())
        self.assertEqual(admin.find_clients("idpass-" + "a" * 32), [])
        form = urllib.parse.parse_qs(sent[0].data.decode())
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["scope"], ["kc-admin-api"])
        self.assertTrue(sent[1].full_url.startswith("https://id.example/admin/realms/idpass/clients?"))


@unittest.skipUnless(LIVE, SKIP)
class IdP223LiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trial = TrialRealm()
        cls.addClassCleanup(cls.trial.delete)
        cls.trial.create()
        cls.client_id = "idpass-" + secrets.token_hex(16)
        cls.panel = MemoryPanel(cls.client_id)
        saved = add_redirect_uri(
            {"client_id": cls.client_id, "redirect_uri": SAVED},
            session=cls.panel, access=cls.panel, store=cls.panel,
        )
        assert saved["status"] == "added", saved
        cls.synced = sync_application(
            {"client_id": cls.client_id},
            session=cls.panel, access=cls.panel, store=cls.panel,
            keycloak=KeycloakClientAdmin(
                BASE, cls.trial.realm, cls.trial.panel_client, cls.trial.panel_secret
            ),
            check_redirect=_registered_redirect,
        )

    def _auth_url(self, redirect_uri, state, challenge):
        query = urllib.parse.urlencode({
            "client_id": self.client_id, "redirect_uri": redirect_uri,
            "response_type": "code", "scope": "openid", "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256",
        })
        return f"{BASE}/realms/{self.trial.realm}/protocol/openid-connect/auth?{query}"

    def _login(self, browser):
        """Runs the real login with the saved address and returns the address Keycloak sends to."""
        verifier, challenge = _pkce()
        state = secrets.token_urlsafe(16)
        form = browser.send(self._auth_url(SAVED, state, challenge))
        self.assertEqual(form.status, 200)
        action = re.search(r'<form[^>]*\baction="([^"]+)"', form.body)
        self.assertIsNotNone(action, "Giriş formu açılmadı")
        sent = browser.send(html.unescape(action.group(1)),
                            {"username": self.trial.username, "password": self.trial.password})
        self.assertEqual(sent.status, 302)
        location = sent.headers["Location"]
        back = urllib.parse.urlsplit(location)
        query = urllib.parse.parse_qs(back.query)
        self.assertEqual(query.get("state"), [state])
        token = browser.send(
            f"{BASE}/realms/{self.trial.realm}/protocol/openid-connect/token",
            {"grant_type": "authorization_code", "client_id": self.client_id,
             "code": query["code"][0], "redirect_uri": SAVED, "code_verifier": verifier},
        )
        self.assertEqual(token.status, 200)
        self.assertTrue(json.loads(token.body).get("access_token"))
        return location

    def _assert_refused(self, browser, uri):
        _, challenge = _pkce()
        answer = browser.send(self._auth_url(uri, secrets.token_urlsafe(16), challenge))
        self.assertEqual(answer.status, 400, uri)
        self.assertIsNone(answer.headers.get("Location"), uri)
        self.assertNotIn("baska.example", answer.body)
        self.assertNotIn('name="password"', answer.body)

    def test_id_p223_a_real_login_returns_only_to_saved_address(self):
        self.assertIn(self.synced["status"], ("created", "updated", "unchanged"))
        clients = self.trial.client(self.client_id)
        self.assertEqual(len(clients), 1)
        self.assertEqual(clients[0]["redirectUris"], [SAVED])
        self.assertTrue(clients[0]["publicClient"])

        location = self._login(Browser())
        back = urllib.parse.urlsplit(location)
        self.assertEqual(f"{back.scheme}://{back.netloc}{back.path}", SAVED)
        self.assertEqual(sorted(urllib.parse.parse_qs(back.query)), ["code", "iss", "session_state", "state"])

    def test_id_p223_b_other_address_is_refused_before_and_after_login(self):
        browser = Browser()
        for uri in OTHERS:
            with self.subTest(uri=uri, signed_in=False):
                self._assert_refused(browser, uri)
        # A signed-in person would be sent back at once. Keycloak must still refuse other addresses.
        self._login(browser)
        # The session is real: the saved address is answered at once, without the password form.
        _, challenge = _pkce()
        again = browser.send(self._auth_url(SAVED, "s", challenge))
        self.assertEqual(again.status, 302)
        self.assertTrue(again.headers["Location"].startswith(SAVED + "?"))
        for uri in OTHERS:
            with self.subTest(uri=uri, signed_in=True):
                self._assert_refused(browser, uri)
        # The refused requests changed nothing on the Keycloak client.
        self.assertEqual(self.trial.client(self.client_id)[0]["redirectUris"], [SAVED])


if __name__ == "__main__":
    unittest.main()
