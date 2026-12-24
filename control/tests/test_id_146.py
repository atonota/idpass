"""ID-146: a test key connects only to a test application, inside the test realm."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.environments import (
    ConfigError,
    EnvironmentMismatch,
    InvalidKey,
    InvalidRequest,
    NotFound,
    Unavailable,
    connection_for,
    hash_key,
    load_realms,
)

ADA = "ORG-ADA"
BORA = "ORG-BORA"
TEST_KEY = "idp_" + "t" * 32
LIVE_NAMED_KEY = "idp_live_" + "x" * 24  # Its name says live, the record says test.
TEST_APP = "idpass-" + "1" * 32
LIVE_APP = "idpass-" + "2" * 32
BORA_APP = "idpass-" + "3" * 32
REALMS = load_realms(
    {
        "test": {"url": "https://id.example", "realm": "idpass-test"},
        "live": {"url": "https://id.example", "realm": "idpass"},
    }
)


class Keys:
    def __init__(self, records):
        self.records = {
            hash_key(key): {"key_hash": hash_key(key), **value}
            for key, value in records.items()
        }
        self.asked = []

    def find_key(self, key_hash):
        self.asked.append(key_hash)
        return self.records.get(key_hash)


class Applications:
    def __init__(self, records):
        self.records = records

    def find_application(self, client_id):
        record = self.records.get(client_id)
        return None if record is None else {"client_id": client_id, **record}


class Directory:
    """Each realm knows only its own clients."""

    def __init__(self, clients=None):
        self.clients = clients or {
            REALMS["test"].issuer: {TEST_APP},
            REALMS["live"].issuer: {LIVE_APP},
        }
        self.searched = []

    def client_exists(self, realm, client_id):
        self.searched.append(realm.issuer)
        return client_id in self.clients.get(realm.issuer, set())


def default_keys():
    return Keys(
        {
            TEST_KEY: {"organization": ADA, "environment": "test", "enabled": 1},
            LIVE_NAMED_KEY: {"organization": ADA, "environment": "test", "enabled": 1},
        }
    )


def default_apps():
    return Applications(
        {
            TEST_APP: {"organization": ADA, "environment": "test"},
            LIVE_APP: {"organization": ADA, "environment": "live"},
            BORA_APP: {"organization": BORA, "environment": "test"},
        }
    )


def connect(
    key, client_id, *, keys=None, apps=None, directory=None, realms=REALMS, body=None
):
    return connection_for(
        key,
        body if body is not None else {"client_id": client_id},
        keys=keys or default_keys(),
        applications=apps or default_apps(),
        realms=realms,
        directory=directory or Directory(),
    )


class Id146Test(unittest.TestCase):
    def test_reject_aliases_and_ambiguous_issuers(self):
        live = {"url": "https://id.example", "realm": "main"}
        for url in ("https://ID.example:443/", "https://id.example:99999", "https://id.example/..",
                    "https://id.example/a//b", "https://id.example/%2e"):
            with self.assertRaises(ConfigError):
                load_realms({"test": {"url": url, "realm": "main"}, "live": live})
        for name in (".", ".."):
            with self.assertRaises(ConfigError):
                load_realms({"test": {"url": "https://id.example", "realm": name}, "live": live})


    def test_id_146_a_test_key_and_test_application(self):
        directory = Directory()
        result = connect(TEST_KEY, TEST_APP, directory=directory)
        self.assertEqual(
            result,
            {
                "environment": "test",
                "issuer": "https://id.example/realms/idpass-test",
                "client_id": TEST_APP,
            },
        )
        # The client was looked up only in the test realm.
        self.assertEqual(directory.searched, [REALMS["test"].issuer])
        self.assertNotIn(TEST_KEY, str(result))

    def test_id_146_b_test_key_and_live_application(self):
        directory = Directory()
        with self.assertRaises(EnvironmentMismatch) as caught:
            connect(TEST_KEY, LIVE_APP, directory=directory)
        self.assertEqual(
            str(caught.exception), "Deneme anahtarı canlı uygulamaya bağlanamaz"
        )
        self.assertEqual(directory.searched, [])  # The live realm was never touched.

    def test_key_name_does_not_decide_environment(self):
        with self.assertRaises(EnvironmentMismatch):
            connect(LIVE_NAMED_KEY, LIVE_APP)
        self.assertEqual(connect(LIVE_NAMED_KEY, TEST_APP)["environment"], "test")

    def test_live_key_cannot_reach_test_application(self):
        keys = Keys(
            {
                "idp_" + "L" * 32: {
                    "organization": ADA,
                    "environment": "live",
                    "enabled": 1,
                }
            }
        )
        with self.assertRaises(EnvironmentMismatch):
            connect("idp_" + "L" * 32, TEST_APP, keys=keys)
        self.assertEqual(
            connect("idp_" + "L" * 32, LIVE_APP, keys=keys)["environment"], "live"
        )

    def test_client_only_in_other_realm_is_not_found(self):
        # The record says test, but the client exists only in the live realm.
        directory = Directory({REALMS["live"].issuer: {TEST_APP}})
        with self.assertRaises(NotFound):
            connect(TEST_KEY, TEST_APP, directory=directory)
        self.assertEqual(directory.searched, [REALMS["test"].issuer])

    def test_other_organization_looks_missing(self):
        with self.assertRaises(NotFound) as caught:
            connect(TEST_KEY, BORA_APP)
        self.assertEqual(str(caught.exception), "Uygulama bulunamadı")
        with self.assertRaises(NotFound):
            connect(TEST_KEY, "idpass-" + "9" * 32)

    def test_request_cannot_choose_environment_or_realm(self):
        for extra in [
            {"environment": "test"},
            {"realm": "idpass"},
            {"issuer": "https://x.example"},
        ]:
            with self.assertRaises(InvalidRequest):
                connect(TEST_KEY, LIVE_APP, body={"client_id": LIVE_APP, **extra})

    def test_bad_disabled_or_unknown_keys(self):
        keys = Keys(
            {TEST_KEY: {"organization": ADA, "environment": "test", "enabled": 0}}
        )
        for key, store in [
            (TEST_KEY, keys),
            ("idp_" + "u" * 32, None),
            ("short", None),
            (None, None),
            ("idp_" + "t" * 31 + "\n", None),
        ]:
            with self.assertRaises(InvalidKey):
                connect(key, TEST_APP, keys=store)
        odd = Keys(
            {TEST_KEY: {"organization": ADA, "environment": "staging", "enabled": 1}}
        )
        with self.assertRaises(InvalidKey):
            connect(TEST_KEY, TEST_APP, keys=odd)

    def test_only_hash_of_key_is_looked_up(self):
        keys = default_keys()
        connect(TEST_KEY, TEST_APP, keys=keys)
        self.assertEqual(keys.asked, [hash_key(TEST_KEY)])
        self.assertNotIn(TEST_KEY, keys.asked)

    def test_unknown_application_environment_is_refused(self):
        apps = Applications({TEST_APP: {"organization": ADA, "environment": None}})
        with self.assertRaises(Unavailable):
            connect(TEST_KEY, TEST_APP, apps=apps)

    def test_directory_error_is_not_success(self):
        class Broken:
            def client_exists(self, realm, client_id):
                raise TimeoutError()

        with self.assertRaises(Unavailable):
            connect(TEST_KEY, TEST_APP, directory=Broken())

    def test_shared_realm_is_refused(self):
        same = {"url": "https://id.example", "realm": "idpass"}
        with self.assertRaises(ConfigError):
            load_realms({"test": same, "live": same})
        with self.assertRaises(ConfigError):
            load_realms(
                {"test": {"url": "http://id.example", "realm": "t"}, "live": same}
            )
        with self.assertRaises(ConfigError):
            load_realms({"test": same})
        with self.assertRaises(Unavailable):
            connect(TEST_KEY, TEST_APP, realms={"test": REALMS["test"]})


if __name__ == "__main__":
    unittest.main()


def test_real_endpoint_reads_separate_idpass_header():
    from unittest.mock import Mock, patch

    from control.idpass_cloud import environments

    frappe = Mock()
    frappe.get_request_header.return_value = TEST_KEY
    with (
        patch.object(environments, "_frappe", frappe),
        patch.object(
            environments, "realms_from_frappe", return_value=(REALMS, Directory())
        ),
        patch.object(environments, "connection_for", return_value={}) as connect_call,
    ):
        environments.connection(client_id=TEST_APP)
    frappe.get_request_header.assert_called_once_with("X-Idpass-Key")
    assert connect_call.call_args.args[0] == TEST_KEY
