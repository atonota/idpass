"""ID-P225 (IP-B13): the same application name lives in both environments, kept apart.

Only isolated test data is used. No real Keycloak, account or customer is touched.
"""

import pathlib
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.applications import Conflict, register_application
from control.idpass_cloud.environments import (
    EnvironmentMismatch,
    KeycloakRealmDirectory,
    NotFound,
    Unavailable,
    connection_for,
    hash_key,
    load_realms,
)

ADMIN = "yonetici@ada.example"
ADA = "ORG-ADA"
TEST_KEY = "idp_" + "t" * 32
LIVE_KEY = "idp_" + "L" * 32
REALMS = load_realms(
    {
        "test": {"url": "https://id.example", "realm": "idpass-test"},
        "live": {"url": "https://id.example", "realm": "idpass"},
    }
)


class Session:
    def current_user(self):
        return ADMIN


class Access:
    def has_write_permission(self, user, organization):
        return (user, organization) == (ADMIN, ADA)

    def is_admin_member(self, user, organization):
        return (user, organization) == (ADMIN, ADA)


class Store:
    """In-memory application records. Serves both registration and connection."""

    def __init__(self):
        self.records = []

    def lock_organization(self, organization):
        return organization == ADA

    def has_application(self, organization, key, environment):
        return any(
            r["organization"] == organization
            and r["name_key"] == key
            and r["environment"] == environment
            for r in self.records
        )

    def client_id_taken(self, client_id):
        return any(r["client_id"] == client_id for r in self.records)

    def insert(self, **record):
        self.records.append(dict(record))
        return dict(record)

    def find_application(self, client_id):
        for r in self.records:
            if r["client_id"] == client_id:
                return dict(r)
        return None


class Keys:
    def __init__(self):
        self.records = {
            hash_key(TEST_KEY): {"organization": ADA, "environment": "test", "enabled": 1},
            hash_key(LIVE_KEY): {"organization": ADA, "environment": "live", "enabled": 1},
        }

    def find_key(self, key_hash):
        record = self.records.get(key_hash)
        return None if record is None else {"key_hash": key_hash, **record}


class Directory:
    """Each realm holds only the clients created in it."""

    def __init__(self):
        self.clients = {}
        self.searched = []

    def add(self, environment, client_id):
        self.clients.setdefault(REALMS[environment].issuer, set()).add(client_id)

    def client_exists(self, realm, client_id):
        self.searched.append(realm.issuer)
        return client_id in self.clients.get(realm.issuer, set())


def register(store, environment, name="Mağaza"):
    return register_application(
        {"organization": ADA, "application_name": name, "environment": environment},
        session=Session(),
        access=Access(),
        store=store,
    )


def connect(key, client_id, store, directory):
    return connection_for(
        key,
        {"client_id": client_id},
        keys=Keys(),
        applications=store,
        realms=REALMS,
        directory=directory,
    )


class IdP225Test(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.directory = Directory()
        self.test_app = register(self.store, "test")
        self.live_app = register(self.store, "live")
        self.directory.add("test", self.test_app["client_id"])
        self.directory.add("live", self.live_app["client_id"])

    def test_id_p225_a_same_name_in_both_environments_each_key_works_at_home(self):
        self.assertEqual(self.test_app["application_name"], "Mağaza")
        self.assertEqual(self.live_app["application_name"], "Mağaza")
        self.assertNotEqual(self.test_app["client_id"], self.live_app["client_id"])
        self.assertEqual(len(self.store.records), 2)

        test = connect(TEST_KEY, self.test_app["client_id"], self.store, self.directory)
        live = connect(LIVE_KEY, self.live_app["client_id"], self.store, self.directory)
        self.assertEqual(test["environment"], "test")
        self.assertEqual(test["issuer"], REALMS["test"].issuer)
        self.assertEqual(live["environment"], "live")
        self.assertEqual(live["issuer"], REALMS["live"].issuer)

    def test_id_p225_b_test_key_cannot_reach_live_application(self):
        with self.assertRaises(EnvironmentMismatch) as caught:
            connect(TEST_KEY, self.live_app["client_id"], self.store, self.directory)
        self.assertEqual(
            str(caught.exception), "Deneme anahtarı canlı uygulamaya bağlanamaz"
        )
        # The live realm was never asked.
        self.assertNotIn(REALMS["live"].issuer, self.directory.searched)
        with self.assertRaises(EnvironmentMismatch):
            connect(LIVE_KEY, self.test_app["client_id"], self.store, self.directory)

    def test_directory_asks_for_admin_scope_in_the_selected_realm(self):
        for stage, key, app in (("test", TEST_KEY, self.test_app), ("live", LIVE_KEY, self.live_app)):
            with self.subTest(stage=stage):
                realm = REALMS[stage]
                directory = KeycloakRealmDirectory({realm.issuer: ("lookup", "trial")})
                client_id = app["client_id"]
                replies = [{"access_token": "trial-access"}, [{"clientId": client_id}]]
                with patch.object(directory, "_json", side_effect=replies) as send:
                    result = connect(key, client_id, self.store, directory)
                self.assertEqual(result["environment"], stage)
                token_request, lookup = (call.args[0] for call in send.call_args_list)
                self.assertEqual(token_request.full_url, realm.issuer + "/protocol/openid-connect/token")
                form = parse_qs(token_request.data.decode())
                self.assertEqual(form.get("scope"), ["kc-admin-api"])
                self.assertEqual(form["grant_type"], ["client_credentials"])
                prefix = f"{realm.base_url}/admin/realms/{realm.realm}/clients?"
                self.assertTrue(lookup.full_url.startswith(prefix))
                self.assertEqual(lookup.get_header("Authorization"), "Bearer trial-access")

    def test_admin_scope_refusal_does_not_retry_without_scope(self):
        directory = KeycloakRealmDirectory({REALMS["test"].issuer: ("lookup", "trial")})
        with patch.object(directory, "_json", side_effect=OSError("invalid_scope")) as send:
            with self.assertRaises(Unavailable):
                connect(TEST_KEY, self.test_app["client_id"], self.store, directory)
        send.assert_called_once()

    def test_same_name_twice_in_one_environment_is_still_refused(self):
        for environment in ("test", "live"):
            with self.assertRaises(Conflict):
                register(self.store, environment, name=" mağaza ")
        self.assertEqual(len(self.store.records), 2)

    def test_test_client_missing_from_test_realm_is_not_found(self):
        # Only the live realm knows the live client. A test app id never matches it.
        directory = Directory()
        directory.add("live", self.test_app["client_id"])
        with self.assertRaises(NotFound):
            connect(TEST_KEY, self.test_app["client_id"], self.store, directory)


if __name__ == "__main__":
    unittest.main()
