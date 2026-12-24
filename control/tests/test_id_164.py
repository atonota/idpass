"""ID-164: the setup example holds the right client and return address, never a secret."""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.snippet import (
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    ReadFailed,
    setup_snippet,
)

ADA_DEV = "gelistirici@ada.example"
STRANGER = "yabanci@bora.example"
CLIENT = "idpass-" + "a" * 32
PORTAL = "https://web.ada.example/geri"
SECRET = "cok-gizli-anahtar-123"
REALMS = {
    "test": {"url": "https://id-test.idpass.example", "realm": "idpass-test"},
    "live": {"url": "https://id.idpass.example", "realm": "idpass"},
}


class Session:
    def __init__(self, user=ADA_DEV):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def __init__(self, allowed=((ADA_DEV, CLIENT),)):
        self.allowed = set(allowed)

    def can_view_application(self, user, client_id):
        return (user, client_id) in self.allowed


class Applications:
    def __init__(self, **changes):
        self.record = {
            "client_id": CLIENT,
            "environment": "live",
            "public_client": 1,
            "redirect_uris": [PORTAL],
            # Fields that must never reach the example.
            "client_secret": SECRET,
            "owner_email": "sahip@ada.example",
        }
        self.record.update(changes)
        self.read = []

    def public_fields(self, client_id):
        self.read.append(client_id)
        return dict(self.record)


def snippet(body, applications=None, session=None, access=None, realms=REALMS):
    return setup_snippet(
        body, session=session or Session(), access=access or Access(),
        applications=applications or Applications(), realms=realms,
    )


BODY = {"client_id": CLIENT, "environment": "live", "language": "javascript"}


class Id164Test(unittest.TestCase):
    def test_id_164_a_ada_web_app_with_javascript(self):
        result = snippet(BODY)
        self.assertEqual(result["client_id"], CLIENT)
        self.assertEqual(result["redirect_uri"], PORTAL)
        self.assertEqual(result["url"], "https://id.idpass.example")
        self.assertEqual(result["realm"], "idpass")
        code = result["code"]
        self.assertIn('import Keycloak from "keycloak-js";', code)
        self.assertIn(f'clientId: "{CLIENT}"', code)
        self.assertIn(f'redirectUri: "{PORTAL}"', code)
        self.assertIn('realm: "idpass"', code)
        self.assertIn('pkceMethod: "S256"', code)
        self.assertNotIn(SECRET, code)
        self.assertNotIn("sahip@ada.example", code)
        self.assertNotIn("secret", code.lower())

    def test_id_164_b_unauthorized_user_gets_no_connection_info(self):
        applications = Applications()
        with self.assertRaises(PermissionDenied) as caught:
            snippet(BODY, applications=applications, session=Session(STRANGER))
        message = str(caught.exception)
        for hidden in (CLIENT, PORTAL, "id.idpass.example", "idpass"):
            self.assertNotIn(hidden, message)
        self.assertEqual(applications.read, [])  # The record was never read.

    def test_missing_application_gets_same_answer(self):
        other = "idpass-" + "b" * 32
        with self.assertRaises(PermissionDenied) as missing:
            snippet({**BODY, "client_id": other})
        with self.assertRaises(PermissionDenied) as foreign:
            snippet(BODY, session=Session(STRANGER))
        self.assertEqual(str(missing.exception), str(foreign.exception))

    def test_guest_is_rejected(self):
        for user in ["Guest", "", None]:
            with self.assertRaises(NotSignedIn):
                snippet(BODY, session=Session(user))

    def test_test_environment_uses_test_realm_only(self):
        result = snippet({**BODY, "environment": "test"}, applications=Applications(environment="test"))
        self.assertEqual(result["realm"], "idpass-test")
        self.assertNotIn("https://id.idpass.example", result["code"])

    def test_environment_must_match_the_record(self):
        with self.assertRaises(InvalidRequest):
            snippet({**BODY, "environment": "test"})

    def test_request_cannot_carry_connection_values(self):
        for extra in [{"url": "https://evil.example"}, {"realm": "x"}, {"client_secret": "x"}, {"user": STRANGER}]:
            with self.assertRaises(InvalidRequest):
                snippet({**BODY, **extra})
        for bad in [{"language": "php"}, {"environment": "prod"}, {"client_id": "idpass-x"}]:
            with self.assertRaises(InvalidRequest):
                snippet({**BODY, **bad})

    def test_confidential_client_gets_no_example(self):
        with self.assertRaises(ReadFailed):
            snippet(BODY, applications=Applications(public_client=0))

    def test_unsafe_saved_address_never_reaches_the_code(self):
        bad = ['https://x.example/"});alert(1)//', "https://*.ada.example/geri", "http://web.ada.example/geri",
               "https://web.ada.example/</script>"]
        applications = Applications(redirect_uris=bad)
        with self.assertRaises(InvalidRequest):
            snippet(BODY, applications=applications)
        result = snippet(BODY, applications=Applications(redirect_uris=bad + [PORTAL]))
        self.assertEqual(result["redirect_uri"], PORTAL)
        for item in bad:
            self.assertNotIn(item, result["code"])

    def test_many_addresses_need_a_registered_choice(self):
        second = "https://web.ada.example/ikinci"
        applications = Applications(redirect_uris=[PORTAL, second])
        with self.assertRaises(InvalidRequest):
            snippet(BODY, applications=applications)
        self.assertEqual(snippet({**BODY, "redirect_uri": second}, applications=applications)["redirect_uri"], second)
        with self.assertRaises(InvalidRequest):
            snippet({**BODY, "redirect_uri": "https://evil.example/geri"}, applications=applications)

    def test_bad_realm_settings_fail_closed(self):
        for realms in [{}, {"live": {"url": "http://id.idpass.example", "realm": "idpass"}},
                       {"live": {"url": "https://id.idpass.example", "realm": "a b"}}, None]:
            with self.assertRaises(ReadFailed):
                snippet(BODY, realms=realms)

    def test_access_error_is_a_refusal(self):
        class Broken:
            def can_view_application(self, user, client_id):
                raise RuntimeError("db down")

        with self.assertRaises(PermissionDenied):
            snippet(BODY, access=Broken())


class FrappeSnippetTest(unittest.TestCase):
    callback = "https://erp.ada.example/api/method/idpass_cloud.login.callback"
    body = {**BODY, "language": "frappe"}

    def test_ip_b32_copy_only_public_settings_with_no_user_bindings(self):
        applications = Applications(redirect_uris=[PORTAL, self.callback], users={"someone": "user"})
        realms = {"live": {"url": "https://issuer.example/auth/", "realm": "platform", "secret": SECRET}}
        result = snippet({**self.body, "redirect_uri": self.callback}, applications, realms=realms)
        self.assertEqual(json.loads(result["code"]), {"idpass": {
            "issuer": "https://issuer.example/auth/realms/platform",
            "client_id": CLIENT,
            "redirect_uri": self.callback,
            "users": {},
        }})
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertNotIn("sahip@ada.example", json.dumps(result))

    def test_ip_b32_uses_the_saved_test_callback_and_test_issuer(self):
        applications = Applications(environment="test", redirect_uris=[self.callback])
        result = snippet({**self.body, "environment": "test"}, applications)
        self.assertEqual(json.loads(result["code"])["idpass"]["issuer"],
                         "https://id-test.idpass.example/realms/idpass-test")

    def test_ip_b32_requires_a_registered_exact_frappe_callback(self):
        for suffix in ("/", "?site=test", "#fragment", "?", "#", "%3F", "/other"):
            with self.subTest(suffix=suffix), self.assertRaises(InvalidRequest):
                snippet(self.body, Applications(redirect_uris=[self.callback + suffix]))
        with self.assertRaises(InvalidRequest):
            snippet(self.body, Applications(redirect_uris=[PORTAL]))
        with self.assertRaises(InvalidRequest):
            snippet({**self.body, "redirect_uri": self.callback}, Applications(redirect_uris=[PORTAL]))

    def test_ip_b32_never_trusts_bindings_or_an_unreadable_application(self):
        app = Applications(redirect_uris=[self.callback])
        with self.assertRaises(PermissionDenied):
            snippet(self.body, app, session=Session(STRANGER))
        self.assertFalse(app.read)
        with self.assertRaises(InvalidRequest):
            snippet({**self.body, "users": {CLIENT: STRANGER}}, app)
        with self.assertRaises(ReadFailed):
            snippet(self.body, Applications(redirect_uris=[self.callback], public_client=0))

    def test_ip_b32_rejects_an_ambiguous_issuer(self):
        for url, realm in (("https://id.example?", "live"), ("https://id.example#", "live"),
                           ("https://id.example", ".."), ("https://id.example", ".")):
            with self.subTest(url=url, realm=realm), self.assertRaises(ReadFailed):
                snippet(self.body, Applications(redirect_uris=[self.callback]),
                        realms={"live": {"url": url, "realm": realm}})


if __name__ == "__main__":
    unittest.main()
