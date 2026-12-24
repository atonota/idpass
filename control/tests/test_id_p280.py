"""ID-P280 (IP-B68): an organization admin closes one test client from the panel.

The closed client gets no new session and its old tokens stop working. Other applications of
the same organization keep working. Keycloak is represented by an in-memory fake here, so the
live Keycloak behaviour (token and refresh refusal for a disabled client) is not proven by this
file.
"""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.applications import (
    PermissionDenied,
    SaveFailed,
    disable_application,
)
from control.idpass_cloud.client_sync import SyncFailed, sync_application

ADMIN = "yonetici@deneme.example"
STRANGER = "yabanci@deneme.example"
ORG = "deneme-kurum"
TARGET = "idpass-" + "1" * 32
OTHER = "idpass-" + "2" * 32
PORTAL = "https://portal.deneme.example/geri"


class Session:
    def __init__(self, user=ADMIN):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def has_write_permission(self, user, organization):
        return user == ADMIN and organization == ORG

    def is_admin_member(self, user, organization):
        return user == ADMIN and organization == ORG


class Store:
    def __init__(self):
        self.records = {
            cid: {
                "organization": ORG,
                "application_name": name,
                "client_id": cid,
                "public_client": 1,
                "environment": "test",
                "keycloak_id": kc,
                "disabled": 0,
            }
            for cid, name, kc in ((TARGET, "Deneme portal", "kc-1"), (OTHER, "Diğer portal", "kc-2"))
        }

    def get_application(self, client_id):
        record = self.records.get(client_id)
        return dict(record) if record else None

    def lock_organization(self, organization):
        return organization == ORG

    def lock_application(self, client_id):
        return client_id in self.records

    def mark_disabled(self, client_id):
        self.records[client_id]["disabled"] = 1

    # Used by the ID-145 sync after the client was closed.
    def mark_synced(self, client_id, keycloak_id):
        self.records[client_id]["keycloak_id"] = keycloak_id


class FakeKeycloak:
    """Admin API plus the token endpoint rule: a disabled client gets no token."""

    def __init__(self):
        self.clients = {
            "kc-1": {"id": "kc-1", "clientId": TARGET, "enabled": True, "publicClient": True},
            "kc-2": {"id": "kc-2", "clientId": OTHER, "enabled": True, "publicClient": True},
        }
        self.fail_update = None
        self.updates = []

    def find_clients(self, client_id):
        return [json.loads(json.dumps(c)) for c in self.clients.values() if c["clientId"] == client_id]

    def update_client(self, uuid, representation):
        if self.fail_update is not None:
            raise self.fail_update
        self.updates.append(uuid)
        self.clients[uuid] = {**json.loads(json.dumps(representation)), "id": uuid}

    def create_client(self, representation):  # pragma: no cover - must never be called here
        raise AssertionError("create_client must not run")

    def _enabled(self, client_id):
        return any(c["clientId"] == client_id and c.get("enabled") is True for c in self.clients.values())

    def new_session(self, client_id):
        return self._enabled(client_id)

    def refresh(self, client_id):
        return self._enabled(client_id)


def close(store, keycloak, user=ADMIN, client_id=TARGET):
    return disable_application(
        {"client_id": client_id}, session=Session(user), access=Access(), store=store, keycloak=keycloak
    )


class IdP280Test(unittest.TestCase):
    def test_id_p280_admin_closes_only_the_target_client(self):
        store, keycloak = Store(), FakeKeycloak()
        self.assertTrue(keycloak.new_session(TARGET))

        result = close(store, keycloak)

        self.assertEqual(result["client_id"], TARGET)
        self.assertIs(result["disabled"], True)
        self.assertEqual(store.records[TARGET]["disabled"], 1)
        self.assertIs(keycloak.clients["kc-1"]["enabled"], False)
        # New login and old access both stop for the closed client.
        self.assertFalse(keycloak.new_session(TARGET))
        self.assertFalse(keycloak.refresh(TARGET))
        # The other application of the same organization is untouched.
        self.assertEqual(store.records[OTHER]["disabled"], 0)
        self.assertIs(keycloak.clients["kc-2"]["enabled"], True)
        self.assertTrue(keycloak.new_session(OTHER))
        self.assertEqual(keycloak.updates, ["kc-1"])

    def test_id_p280_closed_client_is_not_reopened_by_sync(self):
        store, keycloak = Store(), FakeKeycloak()
        close(store, keycloak)
        record = store.records[TARGET]
        record["redirect_uris"] = [PORTAL]

        class SyncAccess:
            def can_manage_application(self, user, client_id):
                return True

        with self.assertRaises(SyncFailed):
            sync_application(
                {"client_id": TARGET}, session=Session(), access=SyncAccess(), store=store,
                keycloak=keycloak, check_redirect=lambda uri: uri,
            )
        self.assertFalse(keycloak.new_session(TARGET))

    def test_id_p280_stranger_cannot_close_and_nothing_changes(self):
        store, keycloak = Store(), FakeKeycloak()
        with self.assertRaises(PermissionDenied):
            close(store, keycloak, user=STRANGER)
        self.assertEqual(store.records[TARGET]["disabled"], 0)
        self.assertTrue(keycloak.new_session(TARGET))
        self.assertEqual(keycloak.updates, [])

    def test_id_p280_keycloak_error_leaves_record_open(self):
        store, keycloak = Store(), FakeKeycloak()
        keycloak.fail_update = TimeoutError("timed out")
        with self.assertRaises(SaveFailed):
            close(store, keycloak)
        self.assertEqual(store.records[TARGET]["disabled"], 0)

    def test_id_p280_unlinked_client_with_matching_name_is_not_touched(self):
        for missing in (None, ""):
            with self.subTest(keycloak_id=missing):
                store, keycloak = Store(), FakeKeycloak()
                store.records[TARGET]["keycloak_id"] = missing
                with self.assertRaises(SaveFailed):
                    close(store, keycloak)
                self.assertEqual(keycloak.updates, [])
                self.assertEqual(store.records[TARGET]["disabled"], 0)
                self.assertTrue(keycloak.new_session(TARGET))

    def test_id_p280_replaced_keycloak_client_is_not_touched(self):
        store, keycloak = Store(), FakeKeycloak()
        keycloak.clients["kc-1"]["id"] = "kc-9"
        keycloak.clients = {"kc-9": keycloak.clients.pop("kc-1"), "kc-2": keycloak.clients["kc-2"]}
        with self.assertRaises(SaveFailed):
            close(store, keycloak)
        self.assertEqual(keycloak.updates, [])
        self.assertEqual(store.records[TARGET]["disabled"], 0)


if __name__ == "__main__":
    unittest.main()
