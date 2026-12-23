"""ID-145: one public Keycloak client with only the code flow, also after repeats and timeouts."""

import io
import json
import pathlib
import socket
import sys
import unittest
import urllib.error

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.client_sync import (  # noqa: E402
    ClientExists,
    InvalidRequest,
    KeycloakClientAdmin,
    NotSignedIn,
    PermissionDenied,
    SyncFailed,
    sync_application,
)

OWNER = "sahip@ada.example"
CLIENT = "idpass-" + "a" * 32
PORTAL = "https://portal.ada.example/geri"


class Session:
    def __init__(self, user=OWNER):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def __init__(self, allowed=((OWNER, CLIENT),)):
        self.allowed = set(allowed)

    def can_manage_application(self, user, client_id):
        return (user, client_id) in self.allowed


class MemoryStore:
    def __init__(self, redirects=(PORTAL,), public=1):
        self.record = {
            "client_id": CLIENT,
            "application_name": "Portal",
            "public_client": public,
            "redirect_uris": list(redirects),
        }
        self.synced = []

    def lock_application(self, client_id):
        return client_id == CLIENT

    def get_application(self, client_id):
        return dict(self.record)

    def mark_synced(self, client_id, keycloak_id):
        self.synced.append((client_id, keycloak_id))


class MemoryKeycloak:
    """Behaves like the Keycloak admin API: the client id is unique in the realm."""

    def __init__(self):
        self.clients = {}
        self.calls = []
        self.fail = {}  # method name -> exception raised before the call takes effect
        self.fail_after = {}  # method name -> exception raised after the call took effect
        self.next_id = 1

    def _maybe_fail(self, table, name):
        error = table.pop(name, None)
        if error is not None:
            raise error

    def find_clients(self, client_id):
        self.calls.append("find")
        self._maybe_fail(self.fail, "find_clients")
        return [json.loads(json.dumps(c)) for c in self.clients.values() if c["clientId"] == client_id]

    def create_client(self, representation):
        self.calls.append("create")
        self._maybe_fail(self.fail, "create_client")
        if any(c["clientId"] == representation["clientId"] for c in self.clients.values()):
            raise ClientExists()
        uuid = f"kc-{self.next_id}"
        self.next_id += 1
        self.clients[uuid] = {**json.loads(json.dumps(representation)), "id": uuid}
        self._maybe_fail(self.fail_after, "create_client")

    def update_client(self, uuid, representation):
        self.calls.append("update")
        self._maybe_fail(self.fail, "update_client")
        self.clients[uuid] = {**json.loads(json.dumps(representation)), "id": uuid}


def run(store, keycloak, body=None, session=None, access=None):
    def check_redirect(uri):
        if uri != PORTAL:
            raise ValueError
        return uri

    return sync_application(
        check_redirect=check_redirect,
        body=body if body is not None else {"client_id": CLIENT},
        session=session or Session(), access=access or Access(), store=store, keycloak=keycloak,
    )


class Id145Test(unittest.TestCase):
    def test_does_not_overwrite_a_replacement_client(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        store.record["keycloak_id"] = "kc-1"
        keycloak.clients["kc-2"] = {"id": "kc-2", "clientId": CLIENT, "publicClient": False}
        with self.assertRaises(SyncFailed):
            run(store, keycloak)
        self.assertEqual(keycloak.calls, ["find"])
        self.assertEqual(store.synced, [])

    def assert_one_public_code_client(self, keycloak):
        self.assertEqual(len(keycloak.clients), 1)
        client = next(iter(keycloak.clients.values()))
        self.assertEqual(client["clientId"], CLIENT)
        self.assertIs(client["publicClient"], True)
        self.assertIs(client["standardFlowEnabled"], True)
        self.assertIs(client["implicitFlowEnabled"], False)
        self.assertIs(client["directAccessGrantsEnabled"], False)
        self.assertIs(client["serviceAccountsEnabled"], False)
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertEqual(client["redirectUris"], [PORTAL])
        self.assertNotIn("secret", client)

    def test_id_145_a_same_portal_version_twice(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        first = run(store, keycloak)
        second = run(store, keycloak)
        self.assertEqual(first["status"], "created")
        self.assertEqual(second["status"], "unchanged")
        self.assertEqual(first["flows"], ["authorization_code"])
        self.assertTrue(first["public_client"])
        self.assert_one_public_code_client(keycloak)
        # The second sync changed nothing in Keycloak.
        self.assertEqual(keycloak.calls.count("create"), 1)
        self.assertEqual(keycloak.calls.count("update"), 0)
        self.assertEqual(store.synced, [(CLIENT, "kc-1"), (CLIENT, "kc-1")])

    def test_id_145_b_timeout_from_admin_service(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        keycloak.fail["create_client"] = TimeoutError("timed out")
        with self.assertRaises(SyncFailed):
            run(store, keycloak)
        self.assertEqual(store.synced, [])  # The panel gets no success.

        result = run(store, keycloak)  # Retrying works.
        self.assertEqual(result["status"], "created")
        self.assert_one_public_code_client(keycloak)
        self.assertEqual(len(store.synced), 1)

    def test_cut_off_create_does_not_make_a_second_client(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        # Keycloak made the client, but the answer never arrived.
        keycloak.fail_after["create_client"] = socket.timeout("timed out")
        with self.assertRaises(SyncFailed):
            run(store, keycloak)
        self.assertEqual(store.synced, [])
        run(store, keycloak)
        self.assert_one_public_code_client(keycloak)
        self.assertEqual(keycloak.calls.count("create"), 1)

    def test_parallel_create_answer_409_uses_existing_client(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        original_find = keycloak.find_clients
        state = {"first": True}

        def find_then_someone_creates(client_id):
            if state.pop("first", False):
                result = original_find(client_id)
                keycloak.clients["kc-9"] = {"clientId": CLIENT, "id": "kc-9", "publicClient": False,
                                            "implicitFlowEnabled": True, "redirectUris": ["*"]}
                return result
            return original_find(client_id)

        keycloak.find_clients = find_then_someone_creates
        result = run(store, keycloak)
        self.assertEqual(result["status"], "updated")
        self.assert_one_public_code_client(keycloak)

    def test_wrong_existing_client_is_corrected(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        keycloak.clients["kc-5"] = {
            "id": "kc-5", "clientId": CLIENT, "name": "Portal", "publicClient": False, "secret": "x",
            "implicitFlowEnabled": True, "directAccessGrantsEnabled": True, "redirectUris": ["https://*"],
        }
        result = run(store, keycloak)
        self.assertEqual(result["status"], "updated")
        client = keycloak.clients["kc-5"]
        self.assertIs(client["publicClient"], True)
        self.assertIs(client["implicitFlowEnabled"], False)
        self.assertIs(client["directAccessGrantsEnabled"], False)
        self.assertEqual(client["redirectUris"], [PORTAL])

    def test_update_timeout_reports_no_success(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        keycloak.clients["kc-5"] = {"id": "kc-5", "clientId": CLIENT, "publicClient": False}
        keycloak.fail["update_client"] = TimeoutError()
        with self.assertRaises(SyncFailed):
            run(store, keycloak)
        self.assertEqual(store.synced, [])

    def test_two_clients_with_same_id_are_not_guessed(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        keycloak.clients["kc-1"] = {"id": "kc-1", "clientId": CLIENT}
        keycloak.clients["kc-2"] = {"id": "kc-2", "clientId": CLIENT}
        with self.assertRaises(SyncFailed):
            run(store, keycloak)
        self.assertEqual(keycloak.calls.count("update"), 0)
        self.assertEqual(store.synced, [])

    def test_result_that_does_not_stick_is_not_success(self):
        store, keycloak = MemoryStore(), MemoryKeycloak()
        keycloak.update_client = lambda uuid, rep: None  # Keycloak ignores the change.
        keycloak.clients["kc-5"] = {"id": "kc-5", "clientId": CLIENT, "publicClient": False}
        with self.assertRaises(SyncFailed):
            run(store, keycloak)
        self.assertEqual(store.synced, [])

    def test_saved_wildcard_or_confidential_record_is_not_sent(self):
        for store in [MemoryStore(redirects=["https://*.ada.example/geri"]), MemoryStore(public=0)]:
            keycloak = MemoryKeycloak()
            with self.assertRaises(SyncFailed):
                run(store, keycloak)
            self.assertEqual(keycloak.clients, {})

    def test_caller_cannot_send_client_settings(self):
        for extra in [{"redirect_uris": ["https://x.example/"]}, {"publicClient": False}, {"secret": "x"}]:
            keycloak = MemoryKeycloak()
            with self.assertRaises(InvalidRequest):
                run(MemoryStore(), keycloak, body={"client_id": CLIENT, **extra})
            self.assertEqual(keycloak.calls, [])

    def test_only_manager_may_sync(self):
        keycloak = MemoryKeycloak()
        with self.assertRaises(PermissionDenied):
            run(MemoryStore(), keycloak, access=Access(allowed=()))
        with self.assertRaises(NotSignedIn):
            run(MemoryStore(), keycloak, session=Session("Guest"))
        self.assertEqual(keycloak.calls, [])


class FakeResponse(io.BytesIO):
    def __init__(self, status, body=None):
        super().__init__(b"" if body is None else json.dumps(body).encode())
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class FakeOpener:
    def __init__(self, answers):
        self.answers = list(answers)
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append((request.get_method(), request.full_url, timeout))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class KeycloakClientAdminTest(unittest.TestCase):
    def admin(self, answers):
        opener = FakeOpener(answers)
        return KeycloakClientAdmin("https://id.example", "idpass", "idpass-admin", "s", timeout=3, opener=opener), opener

    def test_timeout_is_raised_and_sync_fails(self):
        admin, _ = self.admin([urllib.error.URLError(socket.timeout("timed out"))])
        store = MemoryStore()
        with self.assertRaises(SyncFailed):
            run(store, admin)
        self.assertEqual(store.synced, [])

    def test_409_becomes_client_exists(self):
        conflict = urllib.error.HTTPError("https://id.example", 409, "Conflict", {}, io.BytesIO(b""))
        admin, opener = self.admin([FakeResponse(200, {"access_token": "t"}), conflict])
        with self.assertRaises(ClientExists):
            admin.create_client({"clientId": CLIENT})
        self.assertEqual(opener.requests[1][0], "POST")
        self.assertEqual(opener.requests[1][2], 3)

    def test_lookup_is_exact_and_in_one_realm(self):
        admin, opener = self.admin([FakeResponse(200, {"access_token": "t"}), FakeResponse(200, [])])
        self.assertEqual(admin.find_clients(CLIENT), [])
        url = opener.requests[1][1]
        self.assertTrue(url.startswith("https://id.example/admin/realms/idpass/clients?"))
        self.assertIn("clientId=" + CLIENT, url)
        self.assertIn("search=false", url)

    def test_plain_http_is_refused(self):
        with self.assertRaises(ValueError):
            KeycloakClientAdmin("http://id.example", "idpass", "a", "s")


if __name__ == "__main__":
    unittest.main()
