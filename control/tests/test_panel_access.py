"""A customer's own panel server may read idpass with the person's own short-lived token.

The token never comes from a browser of another site. It names the person, this service and one
allowed panel client. Every check that fails leaves the request without a user.
"""

import json
import pathlib
import sys
import threading
import time
import types
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from control.idpass_cloud import panel_access as pa

ISSUER = "https://pass.example.test/realms/platform"
CONFIG = {"issuer": ISSUER, "audience": "identity-console", "clients": ["site-ada"]}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PATH = "/api/method/idpass_cloud.console.applications"
ADA = "ada@example.test"


def jwks(key=KEY, kid="k1"):
    row = RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {"keys": [{**row, "kid": kid, "alg": "RS256", "use": "sig"}]}


def token(key=KEY, kid="k1", **changes):
    now = int(time.time())
    claims = {
        "iss": ISSUER, "sub": "sub-ada", "aud": "identity-console", "azp": "site-ada",
        "iat": now, "exp": now + 300, "typ": "Bearer", **changes,
    }
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, "RS256", {"kid": kid})


class Fetch:
    def __init__(self, body=None):
        self.body = body if body is not None else jwks()
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


def subject(value, config=CONFIG, fetch=None):
    return pa.verified_subject(value, config, pa.KeySet(fetch or Fetch()))


class TokenTest(unittest.TestCase):
    def test_a_valid_person_token_gives_the_subject(self):
        fetch = Fetch()
        self.assertEqual(subject(token(), fetch=fetch), "sub-ada")
        self.assertEqual(fetch.urls, [ISSUER + "/protocol/openid-connect/certs"])

    def test_every_wrong_claim_is_refused(self):
        now = int(time.time())
        cases = {
            "issuer": {"iss": "https://evil.test/realms/platform"},
            "audience": {"aud": "site-ada"},
            "second audience": {"aud": ["identity-console", "press"]},
            "client": {"azp": "site-bora"},
            "no client": {"azp": None},
            "expired": {"exp": now - 60},
            "no expiry": {"exp": None},
            "too long": {"exp": now + 7200},
            "from the future": {"iat": now + 600},
            "no subject": {"sub": None},
            "bad subject": {"sub": "../x y"},
            "identity token": {"typ": "ID"},
            "refresh token": {"typ": "Refresh"},
        }
        for name, changes in cases.items():
            with self.subTest(name), self.assertRaises(pa.TokenRefused):
                subject(token(**changes))

    def test_foreign_key_unsigned_and_broken_tokens_are_refused(self):
        unsigned = jwt.encode({"iss": ISSUER}, None, "none", {"kid": "k1"})
        shared = jwt.encode({"iss": ISSUER}, "x" * 32, "HS256", {"kid": "k1"})
        for value in (token(OTHER_KEY), token(kid="k2"), unsigned, shared, "", "a.b.c", None, "x" * 9000):
            with self.subTest(str(value)[:12]), self.assertRaises(pa.TokenRefused):
                subject(value)

    def test_missing_or_broken_settings_stay_closed(self):
        broken = [
            None, {}, {**CONFIG, "issuer": "http://pass.example.test/realms/platform"},
            {**CONFIG, "audience": ""}, {**CONFIG, "clients": []}, {**CONFIG, "clients": "site-ada"},
            {**CONFIG, "clients": ["*"]}, {**CONFIG, "extra": 1},
        ]
        for config in broken:
            with self.subTest(config), self.assertRaises(pa.TokenRefused):
                subject(token(), config)

    def test_unreachable_keys_are_reported_apart(self):
        with self.assertRaises(pa.KeysUnavailable):
            subject(token(), fetch=Fetch(OSError("down")))

    def test_a_failed_key_read_is_not_repeated_by_every_request(self):
        now, calls = [100.0], []

        def down(url):
            calls.append(url)
            raise OSError("down")

        keys = pa.KeySet(down, clock=lambda: now[0])
        for _ in range(5):
            with self.assertRaises(pa.KeysUnavailable):
                pa.verified_subject(token(), CONFIG, keys)
        self.assertEqual(len(calls), 1)
        now[0] += pa.KEY_RETRY_SECONDS
        with self.assertRaises(pa.KeysUnavailable):
            pa.verified_subject(token(), CONFIG, keys)
        self.assertEqual(len(calls), 2)

    def test_a_known_key_survives_a_short_outage(self):
        now, up = [100.0], [True]
        fetch = Fetch()

        def flaky(url):
            if not up[0]:
                raise OSError("down")
            return fetch(url)

        keys = pa.KeySet(flaky, clock=lambda: now[0])
        self.assertEqual(pa.verified_subject(token(), CONFIG, keys), "sub-ada")
        up[0] = False
        now[0] += pa.KEY_TTL_SECONDS + 1
        self.assertEqual(pa.verified_subject(token(), CONFIG, keys), "sub-ada")
        with self.assertRaises(pa.KeysUnavailable):
            pa.verified_subject(token(kid="new"), CONFIG, keys)
        now[0] += pa.KEY_STALE_SECONDS
        with self.assertRaises(pa.KeysUnavailable):
            pa.verified_subject(token(), CONFIG, keys)

    def test_a_known_key_does_not_wait_for_a_slow_read(self):
        now = [100.0]
        keys = pa.KeySet(Fetch(), clock=lambda: now[0])
        pa.verified_subject(token(), CONFIG, keys)
        now[0] += pa.KEY_TTL_SECONDS + 1
        with keys._lock:  # another request is reading the set
            self.assertEqual(pa.verified_subject(token(), CONFIG, keys), "sub-ada")
            with self.assertRaises(pa.KeysUnavailable):
                pa.verified_subject(token(kid="new"), CONFIG, keys)

    def test_requests_after_a_long_silence_wait_for_the_running_read(self):
        now, started, go = [100.0], threading.Event(), threading.Event()
        fetch = Fetch()

        def slow(url):
            if fetch.urls:
                started.set()
                go.wait(5)
            return fetch(url)

        keys, results = pa.KeySet(slow, clock=lambda: now[0]), []
        pa.verified_subject(token(), CONFIG, keys)
        now[0] += pa.KEY_STALE_SECONDS + 1
        ask = lambda: results.append(pa.verified_subject(token(), CONFIG, keys))  # noqa: E731
        first, second = threading.Thread(target=ask), threading.Thread(target=ask)
        first.start()
        started.wait(5)
        # The running read ends only after the second request has reached the lock.
        lock, waiting = keys._lock, threading.Event()

        class Watched:
            def acquire(self, timeout):
                waiting.set()
                return lock.acquire(timeout=timeout)

            def release(self):
                lock.release()

        keys._lock = Watched()
        second.start()
        self.assertTrue(waiting.wait(5))
        go.set()
        first.join(5)
        second.join(5)
        self.assertEqual(results, ["sub-ada", "sub-ada"])
        self.assertEqual(len(fetch.urls), 2)

    def test_a_withdrawn_key_is_refused_after_the_next_read(self):
        now, rows = [100.0], [None]
        fetch = Fetch()
        keys = pa.KeySet(lambda url: rows[0] or fetch(url), clock=lambda: now[0])
        pa.verified_subject(token(), CONFIG, keys)
        rows[0] = {"keys": []}
        now[0] += pa.KEY_TTL_SECONDS + 1
        with self.assertRaises(pa.TokenRefused):
            pa.verified_subject(token(), CONFIG, keys)

    def test_unknown_key_ids_do_not_fetch_again_and_again(self):
        fetch = Fetch()
        keys = pa.KeySet(fetch)
        for number in range(5):
            with self.assertRaises(pa.TokenRefused):
                pa.verified_subject(token(kid=f"new-{number}"), CONFIG, keys)
        self.assertEqual(len(fetch.urls), 1)


class FakeError(Exception):
    pass


class FakeFrappe(types.SimpleNamespace):
    def __init__(self, path=PATH, authorization=None, user="Guest", conf=CONFIG, links=None, enabled=1, form=None):
        super().__init__()
        self.AuthenticationError = type("AuthenticationError", (FakeError,), {})
        self.PermissionError = type("PermissionError", (FakeError,), {})
        self.ValidationError = type("ValidationError", (FakeError,), {"http_status_code": 417})
        self.session = types.SimpleNamespace(user=user)
        self.conf = {"idpass_panel_access": conf} if conf is not None else {}
        self.form_dict = form if form is not None else {"organization": "ORG"}
        self.local = types.SimpleNamespace(
            request=types.SimpleNamespace(path=path, method="GET"), form_dict=self.form_dict, response={}
        )
        self.authorization = authorization if authorization is not None else "Bearer " + token()
        self.links = {"sub-ada": ADA} if links is None else links
        self.db = types.SimpleNamespace(get_value=self._get_value)
        self.enabled = enabled

    def get_request_header(self, name):
        return self.authorization if name == "Authorization" else None

    def _get_value(self, doctype, filters, field):
        if doctype == "User":
            return self.enabled
        assert (doctype, filters["provider"], filters["parenttype"]) == ("User Social Login", "keycloak", "User")
        return self.links.get(filters["userid"])

    def set_user(self, user):
        self.session.user = user
        self.local.form_dict = {}

    def throw(self, message, error):
        raise error(message)


def authenticate(frappe, fetch=None):
    pa.authenticate(frappe, pa.KeySet(fetch or Fetch()))
    return frappe.session.user


class HookTest(unittest.TestCase):
    def test_the_linked_person_becomes_the_request_user(self):
        frappe = FakeFrappe()
        self.assertEqual(authenticate(frappe), ADA)
        self.assertEqual(frappe.local.form_dict, {"organization": "ORG"})

    def test_other_paths_never_accept_the_token(self):
        for path in (
            "/api/method/idpass_cloud.payments.capture", "/api/method/idpass_cloud.environments.create_key",
            "/api/method/frappe.client.get_list", "/api/resource/User", PATH + "/", "/api/v2/method/idpass_cloud.console.applications",
        ):
            with self.subTest(path):
                self.assertEqual(authenticate(FakeFrappe(path=path)), "Guest")

    def test_requests_without_a_bearer_token_are_left_alone(self):
        for value in ("", "token key:secret", "Basic abc"):
            self.assertEqual(authenticate(FakeFrappe(authorization=value)), "Guest")

    def test_a_cookie_session_cannot_be_mixed_with_a_token(self):
        frappe = FakeFrappe(user="bora@example.test")
        with self.assertRaises(frappe.AuthenticationError):
            authenticate(frappe)

    def test_a_cmd_field_cannot_run_another_method(self):
        frappe = FakeFrappe(form={"cmd": "frappe.client.get_list"})
        with self.assertRaises(frappe.AuthenticationError):
            authenticate(frappe)

    def test_unreadable_keys_answer_try_again_later(self):
        def down(url):
            raise OSError("down")

        frappe = FakeFrappe()
        with self.assertRaises(FakeError) as caught:
            pa.authenticate(frappe, pa.KeySet(down))
        self.assertEqual(caught.exception.http_status_code, 503)
        self.assertTrue(caught.exception.skip_error_log)
        self.assertEqual(frappe.session.user, "Guest")

    def test_a_failed_read_or_write_is_not_a_wrong_value(self):
        from idpass_cloud import applications, callbacks, console, organizations, outage, team, usage

        frappe = FakeFrappe()
        for module, names in (
            (applications, ("ReadFailed", "SaveFailed")),
            (callbacks, ("SaveFailed",)),
            (console, ("ReadFailed",)),
            (organizations, ("SaveFailed",)),
            (team, ("ReadFailed", "SaveFailed")),
            (usage, ("ReadFailed",)),
        ):
            for name in names:
                error = outage.error_type(frappe, getattr(module, name)("x"))
                self.assertEqual(error.http_status_code, 503, (module.__name__, name))
        self.assertIs(outage.error_type(frappe, callbacks.InvalidRedirect("x")), frappe.ValidationError)

    def test_unknown_disabled_and_system_accounts_are_refused(self):
        for frappe in (FakeFrappe(links={}), FakeFrappe(enabled=0), FakeFrappe(links={"sub-ada": "Administrator"})):
            with self.assertRaises(frappe.PermissionError):
                authenticate(frappe)
            self.assertEqual(frappe.session.user, "Guest")
            self.assertEqual(frappe.local.response["idpass_error"], "account_missing")

    def test_without_settings_the_token_is_refused(self):
        frappe = FakeFrappe(conf=None)
        with self.assertRaises(frappe.AuthenticationError):
            authenticate(frappe)

    def test_the_hook_is_registered_and_the_paths_exist(self):
        root = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud"
        self.assertIn('"idpass_cloud.panel_access.validate"', (root / "hooks.py").read_text())
        for path in pa.PATHS:
            module, function = path.removeprefix("/api/method/idpass_cloud.").split(".")
            self.assertRegex((root / f"{module}.py").read_text(), rf"(?m)^def {function}\(\*\*body\)")


if __name__ == "__main__":
    unittest.main()
