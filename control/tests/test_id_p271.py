"""ID-P271 (IP-B59): rotate and revoke an organization management key.

An organization owner uses an active management key on a permitted application connection,
replaces it with a new key while closing the old one, and verifies boundaries:
- The new key works only in its permitted organization and environment.
- The old (or explicitly closed) key is refused immediately.
- Secret key values are never stored or readable again after creation/rotation.
- An invited application developer (ID-207), another organization's owner, or Guest
  cannot issue, read, rotate, or close organization keys.

Only isolated in-memory test data is used. No live Frappe site, Keycloak server,
real account, payment, or customer data is touched.
"""

import json
import pathlib
import re
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud import environments, team

OWNER_ADA = "sahip@ada.example"
OWNER_BORA = "sahip@bora.example"
DEV = "gelistirici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
ADA_TEST_APP = "idpass-" + "1" * 32
ADA_LIVE_APP = "idpass-" + "2" * 32
BORA_TEST_APP = "idpass-" + "3" * 32

ORGANIZATION = "Idpass Organization"
MEMBER = "Idpass Organization Member"
APPLICATION = "Idpass Application"
DEVELOPER = "Idpass Application Developer"
API_KEY = "Idpass API Key"

ENV_CONFIG = {
    "test": {
        "url": "https://id.example",
        "realm": "idpass-test",
        "admin_client_id": "panel-test",
        "admin_client_secret": "test-only-placeholder",
    },
    "live": {
        "url": "https://id.example",
        "realm": "idpass",
        "admin_client_id": "panel-live",
        "admin_client_secret": "live-only-placeholder",
    },
}
REALMS = environments.load_realms(
    {k: {"url": v["url"], "realm": v["realm"]} for k, v in ENV_CONFIG.items()}
)


class LocalDoc:
    """In-memory stand-in for a Frappe Document with IdpassAPIKey validation."""

    def __init__(self, site, values):
        self._site = site
        self._values = dict(values)
        self.doctype = self._values["doctype"]
        self.owner = site.session.user
        self.name = None

    def get(self, key, default=None):
        return self._values.get(key, default)

    def insert(self, ignore_permissions=False):
        site = self._site
        if not ignore_permissions:
            if self.doctype == API_KEY and "System Manager" not in site.roles_of(site.session.user):
                raise site.PermissionError("Idpass API Key requires System Manager")
        if self.doctype == API_KEY:
            key_hash = self._values.get("key_hash") or ""
            if not re.fullmatch(r"[0-9a-f]{64}", key_hash):
                raise site.ValidationError("Geçerli bir anahtar özeti girin.")
            if site.db.exists(API_KEY, {"key_hash": key_hash}):
                raise site.DuplicateEntryError("key_hash")
        site._seq += 1
        self.name = f"rec{site._seq:07d}"
        row = {**self._values, "name": self.name, "owner": self.owner}
        site.tables[self.doctype].append(row)
        return self


class LocalFrappe:
    """Isolated in-memory Frappe stand-in for organization, team and API key adapters."""

    class AuthenticationError(Exception):
        pass

    class PermissionError(Exception):
        pass

    class ValidationError(Exception):
        pass

    class DoesNotExistError(Exception):
        pass

    class DuplicateEntryError(Exception):
        pass

    def __init__(self):
        self._seq = 0
        self._headers = {}
        self.conf = {"idpass_environments": ENV_CONFIG}
        self.session = SimpleNamespace(user="Guest")
        self.tables = {
            ORGANIZATION: [
                {"name": ADA, "owner_user": OWNER_ADA},
                {"name": BORA, "owner_user": OWNER_BORA},
            ],
            MEMBER: [
                {"name": "m1", "organization": ADA, "user": OWNER_ADA, "role": "Admin"},
                {"name": "m2", "organization": BORA, "user": OWNER_BORA, "role": "Admin"},
            ],
            APPLICATION: [
                {
                    "name": "ada-test",
                    "organization": ADA,
                    "client_id": ADA_TEST_APP,
                    "environment": "test",
                    "public_client": 1,
                },
                {
                    "name": "ada-live",
                    "organization": ADA,
                    "client_id": ADA_LIVE_APP,
                    "environment": "live",
                    "public_client": 1,
                },
                {
                    "name": "bora-test",
                    "organization": BORA,
                    "client_id": BORA_TEST_APP,
                    "environment": "test",
                    "public_client": 1,
                },
            ],
            DEVELOPER: [],
            API_KEY: [],
        }
        self.db = SimpleNamespace(
            get_value=self._get_value,
            exists=self._exists,
            set_value=self._set_value,
        )

    def roles_of(self, user):
        return []

    def sign_in(self, user, headers=None):
        self.session.user = user
        self._headers = dict(headers or {})

    def get_request_header(self, name):
        return self._headers.get(name)

    def throw(self, message, exc=ValidationError):
        raise exc(message)

    def get_doc(self, values):
        return LocalDoc(self, values)

    def _find(self, doctype, filters):
        if isinstance(filters, str):
            filters = {"name": filters}
        return [
            row
            for row in self.tables[doctype]
            if all(row.get(k) == v for k, v in filters.items())
        ]

    def _get_value(self, doctype, filters, fields="name", as_dict=False, for_update=False):
        rows = self._find(doctype, filters)
        if not rows:
            return None
        row = rows[0]
        if isinstance(fields, str):
            return row.get(fields)
        picked = {field: row.get(field) for field in fields}
        return picked if as_dict else tuple(picked.values())

    def _exists(self, doctype, filters):
        return bool(self._find(doctype, filters))

    def _set_value(self, doctype, name, field, value=None):
        values = field if isinstance(field, dict) else {field: value}
        for row in self._find(doctype, name):
            row.update(values)

    def get_all(self, doctype, filters=None, fields=None, pluck=None, **_):
        rows = self._find(doctype, filters or {})
        if pluck:
            return [row.get(pluck) for row in rows]
        if fields:
            return [{field: row.get(field) for field in fields} for row in rows]
        return [dict(row) for row in rows]

    def has_permission(self, doctype, ptype="read", doc=None, user=None):
        if doctype == API_KEY:
            return "System Manager" in self.roles_of(user)
        if doctype == ORGANIZATION:
            organization = doc
        else:
            organization = self._get_value(APPLICATION, doc, "organization")
        return self._exists(MEMBER, {"organization": organization, "user": user, "role": "Admin"})


class LocalDirectory:
    """Isolated realm directory: each realm knows only the clients registered in it."""

    def __init__(self):
        self.clients = {
            REALMS["test"].issuer: {ADA_TEST_APP, BORA_TEST_APP},
            REALMS["live"].issuer: {ADA_LIVE_APP},
        }
        self.searched = []

    def client_exists(self, realm, client_id):
        self.searched.append(realm.issuer)
        return client_id in self.clients.get(realm.issuer, set())


class IdP271Test(unittest.TestCase):
    def setUp(self):
        self.f = LocalFrappe()
        self.directory = LocalDirectory()
        self.session = team.FrappeSessionUser(self.f)
        self.access = team.FrappeTeamAccess(self.f)
        self.keys = environments.FrappeKeyStore(self.f)
        self.apps = environments.FrappeApplicationStore(self.f)

    def connect(self, api_key, client_id):
        return environments.connection_for(
            api_key,
            {"client_id": client_id},
            keys=self.keys,
            applications=self.apps,
            realms=REALMS,
            directory=self.directory,
        )

    def test_id_p271_a_rotate_management_key_and_allow_only_permitted_operation(self):
        self.f.sign_in(OWNER_ADA)
        first = environments.issue_key(
            {"organization": ADA, "environment": "test"},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        old_id = first["key_id"]
        old_secret = first["api_key"]
        self.assertEqual(first["organization"], ADA)
        self.assertEqual(first["environment"], "test")
        self.assertTrue(first["enabled"])
        self.assertRegex(old_secret, r"^idp_[A-Za-z0-9_-]{24,200}$")
        self.assertNotEqual(old_id, old_secret)

        # 1. Perform a permitted operation with the initial organization key.
        initial_conn = self.connect(old_secret, ADA_TEST_APP)
        self.assertEqual(
            initial_conn,
            {
                "environment": "test",
                "issuer": "https://id.example/realms/idpass-test",
                "client_id": ADA_TEST_APP,
            },
        )

        # 2. Replace with a new key and close the old one.
        rotated = environments.rotate_key(
            {"organization": ADA, "key_id": old_id},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        new_id = rotated["key_id"]
        new_secret = rotated["api_key"]
        self.assertEqual(rotated["organization"], ADA)
        self.assertEqual(rotated["environment"], "test")
        self.assertEqual(rotated["revoked_key_id"], old_id)
        self.assertTrue(rotated["enabled"])
        self.assertNotEqual(new_id, old_id)
        self.assertNotEqual(new_secret, old_secret)
        self.assertRegex(new_secret, r"^idp_[A-Za-z0-9_-]{24,200}$")

        # 3. The new key works on its permitted operation (same organization and environment).
        self.directory.searched.clear()
        allowed_conn = self.connect(new_secret, ADA_TEST_APP)
        self.assertEqual(
            allowed_conn,
            {
                "environment": "test",
                "issuer": "https://id.example/realms/idpass-test",
                "client_id": ADA_TEST_APP,
            },
        )
        self.assertEqual(self.directory.searched, [REALMS["test"].issuer])

        # 4. The new key is refused outside its permitted scope (live environment or other organization).
        self.directory.searched.clear()
        with self.assertRaises(environments.EnvironmentMismatch) as live_err:
            self.connect(new_secret, ADA_LIVE_APP)
        self.assertEqual(
            str(live_err.exception), "Deneme anahtarı canlı uygulamaya bağlanamaz"
        )
        self.assertEqual(self.directory.searched, [])

        with self.assertRaises(environments.NotFound) as foreign_err:
            self.connect(new_secret, BORA_TEST_APP)
        self.assertEqual(str(foreign_err.exception), "Uygulama bulunamadı")

    def test_id_p271_b_old_key_is_blocked_and_secret_is_never_read_again(self):
        self.f.sign_in(OWNER_ADA)
        first = environments.issue_key(
            {"organization": ADA, "environment": "test"},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        old_id, old_secret = first["key_id"], first["api_key"]
        self.assertEqual(self.connect(old_secret, ADA_TEST_APP)["client_id"], ADA_TEST_APP)

        rotated = environments.rotate_key(
            {"organization": ADA, "key_id": old_id},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        new_id, new_secret = rotated["key_id"], rotated["api_key"]

        # 1. Old key cannot access anymore.
        with self.assertRaises(environments.InvalidKey) as old_err:
            self.connect(old_secret, ADA_TEST_APP)
        self.assertEqual(str(old_err.exception), "Anahtar geçersiz")

        # Rotating an already-closed key is refused and creates no extra key.
        with self.assertRaises(environments.Conflict):
            environments.rotate_key(
                {"organization": ADA, "key_id": old_id},
                session=self.session,
                access=self.access,
                keys=self.keys,
            )
        self.assertEqual(len(self.f.tables[API_KEY]), 2)

        # 2. Secret values are never stored in the database and never readable again.
        stored_dump = json.dumps(self.f.tables[API_KEY])
        self.assertNotIn(old_secret, stored_dump)
        self.assertNotIn(new_secret, stored_dump)

        listed_all = environments.list_keys(
            {"organization": ADA},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        listed_old = environments.list_keys(
            {"organization": ADA, "key_id": old_id},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        listed_new = environments.list_keys(
            {"organization": ADA, "key_id": new_id},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        self.assertEqual(
            listed_all,
            {
                "organization": ADA,
                "keys": [
                    {"key_id": old_id, "environment": "test", "enabled": False},
                    {"key_id": new_id, "environment": "test", "enabled": True},
                ],
            },
        )
        self.assertEqual(
            listed_old["keys"],
            [{"key_id": old_id, "environment": "test", "enabled": False}],
        )
        self.assertEqual(
            listed_new["keys"],
            [{"key_id": new_id, "environment": "test", "enabled": True}],
        )
        for payload in (listed_all, listed_old, listed_new):
            serialized = json.dumps(payload)
            for forbidden in (
                old_secret,
                new_secret,
                environments.hash_key(old_secret),
                environments.hash_key(new_secret),
                "api_key",
                "key_hash",
            ):
                self.assertNotIn(forbidden, serialized)

        # Asking to reveal a secret or passing extra fields is rejected.
        for bad_body in (
            {"organization": ADA, "key_id": new_id, "include_secret": True},
            {"organization": ADA, "reveal": True},
        ):
            with self.assertRaises(environments.InvalidRequest):
                environments.list_keys(
                    bad_body, session=self.session, access=self.access, keys=self.keys
                )
        with self.assertRaises(environments.InvalidRequest):
            environments.rotate_key(
                {"organization": ADA, "key_id": new_id, "environment": "live"},
                session=self.session,
                access=self.access,
                keys=self.keys,
            )

        # 3. ID-207 boundary: an accepted application developer, foreign owner, or Guest cannot manage keys.
        self.f.tables[DEVELOPER].append(
            {
                "name": "dev1",
                "application": "ada-test",
                "client_id": ADA_TEST_APP,
                "organization": ADA,
                "user": DEV,
                "scope": "connection",
                "status": "Invited",
            }
        )
        self.f.sign_in(DEV)
        team.accept_invitation(
            {"client_id": ADA_TEST_APP},
            session=self.session,
            store=team.FrappeTeamStore(self.f),
        )
        self.assertTrue(
            team.can_manage_connection(
                DEV, ADA_TEST_APP, access=self.access, store=team.FrappeTeamStore(self.f)
            )
        )

        for actor, expected_exc in (
            (DEV, environments.PermissionDenied),
            (OWNER_BORA, environments.PermissionDenied),
            ("Guest", environments.NotSignedIn),
        ):
            self.f.sign_in(actor)
            with self.assertRaises(expected_exc):
                environments.issue_key(
                    {"organization": ADA, "environment": "test"},
                    session=self.session,
                    access=self.access,
                    keys=self.keys,
                )
            with self.assertRaises(expected_exc):
                environments.list_keys(
                    {"organization": ADA},
                    session=self.session,
                    access=self.access,
                    keys=self.keys,
                )
            with self.assertRaises(expected_exc):
                environments.rotate_key(
                    {"organization": ADA, "key_id": new_id},
                    session=self.session,
                    access=self.access,
                    keys=self.keys,
                )
            with self.assertRaises(expected_exc):
                environments.revoke_key(
                    {"organization": ADA, "key_id": new_id},
                    session=self.session,
                    access=self.access,
                    keys=self.keys,
                )

        # Active replacement key still works after unauthorized attempts, until the owner closes it.
        self.assertEqual(self.connect(new_secret, ADA_TEST_APP)["client_id"], ADA_TEST_APP)
        self.f.sign_in(OWNER_ADA)
        closed = environments.revoke_key(
            {"organization": ADA, "key_id": new_id},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        self.assertEqual(
            closed,
            {
                "organization": ADA,
                "key_id": new_id,
                "environment": "test",
                "enabled": False,
            },
        )
        with self.assertRaises(environments.InvalidKey):
            self.connect(new_secret, ADA_TEST_APP)

    def test_frappe_endpoints_wire_session_and_header(self):
        self.f.sign_in(OWNER_ADA)
        with (
            patch.object(environments, "_frappe", self.f),
            patch.object(team, "_frappe", self.f),
            patch.object(
                environments, "realms_from_frappe", return_value=(REALMS, self.directory)
            ),
        ):
            created = environments.create_key(organization=ADA, environment="test")
            self.f.sign_in(OWNER_ADA, headers={"X-Idpass-Key": created["api_key"]})
            self.assertEqual(
                environments.connection(client_id=ADA_TEST_APP)["client_id"],
                ADA_TEST_APP,
            )

            rotated = environments.rotate(organization=ADA, key_id=created["key_id"])
            with self.assertRaises(self.f.AuthenticationError):
                environments.connection(client_id=ADA_TEST_APP)

            self.f.sign_in(OWNER_ADA, headers={"X-Idpass-Key": rotated["api_key"]})
            self.assertEqual(
                environments.connection(client_id=ADA_TEST_APP)["client_id"],
                ADA_TEST_APP,
            )

            visible = environments.keys(organization=ADA)
            self.assertNotIn(created["api_key"], json.dumps(visible))
            self.assertNotIn(rotated["api_key"], json.dumps(visible))

            environments.revoke(organization=ADA, key_id=rotated["key_id"])
            with self.assertRaises(self.f.AuthenticationError):
                environments.connection(client_id=ADA_TEST_APP)

    def test_cross_organization_key_id_and_live_rotation_and_failed_disable(self):
        self.f.sign_in(OWNER_BORA)
        bora_key = environments.issue_key(
            {"organization": BORA, "environment": "test"},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )

        # ORG-ADA owner cannot read, rotate or close ORG-BORA's key_id under ORG-ADA.
        self.f.sign_in(OWNER_ADA)
        for fn in (environments.list_keys, environments.rotate_key, environments.revoke_key):
            with self.assertRaises(environments.NotFound):
                fn(
                    {"organization": ADA, "key_id": bora_key["key_id"]},
                    session=self.session,
                    access=self.access,
                    keys=self.keys,
                )
        with self.assertRaises(environments.InvalidRequest):
            environments.list_keys(
                {"organization": ADA, "key_id": None},
                session=self.session,
                access=self.access,
                keys=self.keys,
            )
        self.assertEqual(
            self.connect(bora_key["api_key"], BORA_TEST_APP)["client_id"],
            BORA_TEST_APP,
        )

        # Live key rotation preserves live scope and blocks test applications.
        live_first = environments.issue_key(
            {"organization": ADA, "environment": "live"},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        self.assertEqual(
            self.connect(live_first["api_key"], ADA_LIVE_APP)["environment"], "live"
        )
        live_next = environments.rotate_key(
            {"organization": ADA, "key_id": live_first["key_id"]},
            session=self.session,
            access=self.access,
            keys=self.keys,
        )
        with self.assertRaises(environments.InvalidKey):
            self.connect(live_first["api_key"], ADA_LIVE_APP)
        self.assertEqual(
            self.connect(live_next["api_key"], ADA_LIVE_APP)["environment"], "live"
        )
        with self.assertRaises(environments.EnvironmentMismatch):
            self.connect(live_next["api_key"], ADA_TEST_APP)

        # If disabling the old key fails partway through rotation, the replacement key does not stay active.
        original_set_value = self.f.db.set_value

        def fail_on_old(doctype, name, field, value=None):
            if name == live_next["key_id"]:
                raise RuntimeError("db write failed")
            return original_set_value(doctype, name, field, value)

        self.f.db.set_value = fail_on_old
        attempted_tokens = []

        def capture_token():
            tok = environments._default_api_key()
            attempted_tokens.append(tok)
            return tok

        with self.assertRaises(environments.SaveFailed):
            environments.rotate_key(
                {"organization": ADA, "key_id": live_next["key_id"]},
                session=self.session,
                access=self.access,
                keys=self.keys,
                token=capture_token,
            )
        self.f.db.set_value = original_set_value
        self.assertEqual(len(attempted_tokens), 1)
        with self.assertRaises(environments.InvalidKey):
            self.connect(attempted_tokens[0], ADA_LIVE_APP)


if __name__ == "__main__":
    unittest.main()
