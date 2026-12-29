"""ID-P272 (IP-B60): verify the management panel in a customer account without System Manager.

An organization owner opens the panel, registers a trial application with its HTTPS return
address, switches the application from test ("deneme") to live ("canlı") settings, signs out
and signs back in. Both the return address and the live environment selection stay preserved
across sign-in sessions, while test API keys can no longer connect to the live application.

Only isolated synthetic test data (.example) and in-memory Frappe/Keycloak stand-ins are used.
No live Frappe site, live Keycloak server, real account, money or customer data is touched.
"""

from __future__ import annotations

import contextlib
import copy
import datetime
import importlib
import json
import pathlib
import sys
import types
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.idpass_cloud import (
    applications,
    callbacks,
    can_manage,
    client_sync,
    console,
    environments,
    organizations,
    snippet,
    team,
)

DOCTYPE_ROOT = ROOT / "control" / "idpass_cloud" / "idpass_cloud" / "doctype"
KEYCLOAK_JSON = ROOT / "keycloak.json"

OWNER_ADA = "sahip@ada.example"
OWNER_ADA_SUB = "kc-sub-ada-owner-0001"
OWNER_BORA = "sahip@bora.example"
OWNER_BORA_SUB = "kc-sub-bora-owner-0002"
LIMITED_DEV = "gelistirici@ada.example"
SYSTEM_ADMIN = "sistem@idpass.example"

PORTAL_CALLBACK = "https://portal.ada.example/geri"
PORTAL_LIVE_CALLBACK = "https://portal.ada.example/canli-geri"

TEST_KEY = "idp_" + "t" * 32
LIVE_KEY = "idp_" + "L" * 32

REALM_CONFIG = {
    "test": {
        "url": "https://id-test.idpass.example",
        "realm": "idpass-test",
        "admin_client_id": "panel-test-admin",
        "admin_client_secret": "test-admin-secret-only-local",
    },
    "live": {
        "url": "https://id.idpass.example",
        "realm": "idpass",
        "admin_client_id": "panel-live-admin",
        "admin_client_secret": "live-admin-secret-only-local",
    },
}


def _load_doctype_permissions() -> dict[str, list[dict]]:
    table = {}
    for meta_file in DOCTYPE_ROOT.glob("*/*.json"):
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        table[meta["name"]] = meta.get("permissions", [])
    return table


DOCTYPE_PERMISSIONS = _load_doctype_permissions()


class _FrappeError(Exception):
    pass


class _AuthenticationError(_FrappeError):
    pass


class _PermissionError(_FrappeError):
    pass


class _ValidationError(_FrappeError):
    pass


class _DuplicateEntryError(_FrappeError):
    pass


class _DoesNotExistError(_FrappeError):
    pass


class _QueryDeadlockError(_FrappeError):
    pass


class _QueryTimeoutError(_FrappeError):
    pass


class _RateLimitExceededError(_ValidationError):
    pass


class _OutgoingEmailError(Exception):
    pass


class IsolatedFrappeSite:
    """In-memory Frappe 16 stand-in enforcing the real DocType JSON permission rules."""

    AuthenticationError = _AuthenticationError
    PermissionError = _PermissionError
    ValidationError = _ValidationError
    DuplicateEntryError = _DuplicateEntryError
    DoesNotExistError = _DoesNotExistError
    QueryDeadlockError = _QueryDeadlockError
    QueryTimeoutError = _QueryTimeoutError
    RateLimitExceededError = _RateLimitExceededError
    OutgoingEmailError = _OutgoingEmailError

    def __init__(self):
        self.session = types.SimpleNamespace(user="Guest")
        self.local = types.SimpleNamespace(response={})
        self.conf = {"idpass_environments": json.loads(json.dumps(REALM_CONFIG))}
        self.roles_by_user: dict[str, set[str]] = {}
        self.tables: dict[str, list[dict]] = {
            "User": [],
            "User Social Login": [],
            "Idpass Organization": [],
            "Idpass Organization Member": [],
            "Idpass Application": [],
            "Idpass Redirect URI": [],
            "Social Login Key": [],
            "Idpass Application Developer": [],
            "Idpass API Key": [],
            "Email Queue": [],
            "DocType": [{"name": "Idpass Application Developer"}],
        }
        self.now = datetime.datetime(2026, 12, 29, 9, 0)
        self.utils = types.SimpleNamespace(now_datetime=lambda: self.now, get_url=self._get_url)
        self._seq = 0
        self.db = types.SimpleNamespace(
            get_value=self._get_value,
            exists=self._exists,
            set_value=self._set_value,
            commit=self._commit,
            rollback=self._rollback,
            sql=self._sql,
            count=lambda doctype, filters: len(self._find(doctype, filters)),
        )
        self.conf["host_name"] = "https://hesap.example"
        self._committed = None
        self.turns: set[str] = set()  # Applications whose turn a request holds.
        self.keycloak = {name: MemoryRealmKeycloak("kc-" + name) for name in REALM_CONFIG}

    def _sql(self, query: str, values: tuple = ()) -> tuple:
        if query.startswith("select get_lock("):
            if values[0] in self.turns:
                return ((0,),)
            self.turns.add(values[0])
            return ((1,),)
        assert query.startswith("select release_lock("), query
        self.turns.remove(values[0])
        return ((1,),)

    def _get_url(self, uri: str, allow_header_override: bool = True) -> str:
        # Without the setting, Frappe takes the address from the request. Here a person sent a false one.
        return self.conf.get("host_name", "https://sahte.example" if allow_header_override else "http://site") + uri

    def sendmail(self, **message) -> dict:
        """Frappe only puts the message in its queue. Nothing leaves this test."""
        row = {
            "name": self._next_name("EMAIL"),
            "owner": self.session.user,
            "creation": self.now,
            "status": "Not Sent",
            **message,
        }
        self.tables["Email Queue"].append(row)
        return row

    def clear_messages(self) -> None:
        pass

    def _commit(self) -> None:
        self._committed = copy.deepcopy(self.tables)

    def _rollback(self) -> None:
        assert self._committed is not None, "a rollback needs an earlier commit in this test"
        self.tables = copy.deepcopy(self._committed)

    def add_user(self, email: str, *, subject: str | None = None, roles: tuple[str, ...] = ()) -> None:
        # Every signed-in Frappe Website User gets "All", never "System Manager" unless granted.
        self.roles_by_user[email] = {"All", *roles}
        self.tables["User"].append({"name": email, "owner": email, "enabled": 1})
        if subject is not None:
            self.tables["User Social Login"].append(
                {
                    "name": f"usl-{len(self.tables['User Social Login']) + 1}",
                    "parent": email,
                    "parenttype": "User",
                    "provider": "keycloak",
                    "userid": subject,
                }
            )

    def sign_in(self, user: str) -> None:
        # Replace the session object just like a fresh HTTP request after re-login.
        self.session = types.SimpleNamespace(user=user)

    def sign_out(self) -> None:
        self.session = types.SimpleNamespace(user="Guest")

    def get_roles(self, user: str | None = None) -> list[str]:
        who = self.session.user if user is None else user
        if not who or who == "Guest":
            return ["Guest"]
        return sorted(self.roles_by_user.get(who, {"All"}))

    def has_permission(self, doctype: str, ptype: str = "read", doc=None, user: str | None = None) -> bool:
        who = self.session.user if user is None else user
        if not who or who == "Guest":
            return False
        roles = set(self.get_roles(who))
        if doctype == "Installed Applications":
            return "System Manager" in roles and ptype == "read"
        rules = DOCTYPE_PERMISSIONS.get(doctype, [])
        target_row = None
        if doc is not None:
            doc_name = doc.name if hasattr(doc, "name") else doc
            rows = self._find(doctype, {"name": doc_name})
            if not rows:
                return False
            target_row = rows[0]
        for rule in rules:
            if rule.get("role") not in roles:
                continue
            if not rule.get(ptype):
                continue
            if rule.get("if_owner"):
                if target_row is not None and target_row.get("owner") != who:
                    continue
            return True
        return False

    def whitelist(self, methods=None, allow_guest: bool = False):
        def decorator(fn):
            return fn

        return decorator

    def throw(self, message: str, exc=_ValidationError):
        raise exc(message)

    def _next_name(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq}"

    def _matches(self, row: dict, filters: dict) -> bool:
        for key, expected in filters.items():
            actual = row.get(key)
            if isinstance(expected, list) and len(expected) == 2 and expected[0] == "in":
                if actual not in expected[1]:
                    return False
            elif isinstance(expected, list) and len(expected) == 2 and expected[0] == ">":
                if not actual > expected[1]:
                    return False
            elif isinstance(expected, list) and len(expected) == 2 and expected[0] == "!=":
                if actual == expected[1]:
                    return False
            elif actual != expected:
                return False
        return True

    def _find(self, doctype: str, filters) -> list[dict]:
        if filters is None:
            return list(self.tables[doctype])
        if isinstance(filters, str):
            filters = {"name": filters}
        return [row for row in self.tables[doctype] if self._matches(row, filters)]

    def _get_value(self, doctype: str, filters, fields="name", as_dict: bool = False, for_update: bool = False):
        rows = self._find(doctype, filters)
        if not rows:
            return None
        row = rows[0]
        if isinstance(fields, str):
            return row.get(fields)
        picked = {field: row.get(field) for field in fields}
        return picked if as_dict else tuple(picked.values())

    def _exists(self, doctype: str, filters) -> bool:
        return bool(self._find(doctype, filters))

    def _set_value(self, doctype: str, name, field, value=None) -> None:
        updates = field if isinstance(field, dict) else {field: value}
        for row in self._find(doctype, name):
            row.update(updates)

    def get_all(self, doctype: str, filters=None, fields=None, pluck: str | None = None, order_by=None, **_kwargs) -> list:
        rows = self._find(doctype, filters or {})
        if order_by == "creation asc":
            rows.sort(key=lambda row: str(row.get("creation") or ""))
        if pluck is not None:
            return [row.get(pluck) for row in rows]
        if fields is not None:
            return [{field: row.get(field) for field in fields} for row in rows]
        return [dict(row) for row in rows]

    def get_doc(self, arg1, arg2=None):
        from control.idpass_cloud.records import ManagedRecord

        site = self

        class FakeDoc(ManagedRecord):
            def __init__(self, data: dict, existing_row: dict | None = None):
                self._data = dict(data)
                self._row = existing_row
                self.doctype = self._data["doctype"]
                self.name = self._data.get("name")
                self.owner = self._data.get("owner", site.session.user)

            def get(self, key: str, default=None):
                return self._data.get(key, default)

            def set(self, key: str, value) -> None:
                self._data[key] = value
                setattr(self, key, value)

            def insert(self) -> None:
                self.validate()
                if not site.has_permission(self.doctype, ptype="create", user=site.session.user):
                    raise site.PermissionError("Kaydetme yetkiniz yok")
                prefix = self.doctype.upper().replace("IDPASS ", "").replace(" ", "-")
                self.name = self.name or site._next_name(prefix)
                self._data["name"] = self.name
                self._data["owner"] = self.owner
                if self.doctype == "Idpass Organization":
                    self._data.setdefault("free_monthly_users", 10000)
                    self._data.setdefault("login_google", 1)
                    self._data.setdefault("login_passkey", 1)
                row = dict(self._data)
                site.tables[self.doctype].append(row)
                self._row = row
                if self.doctype == "Idpass Organization":
                    from control.idpass_cloud.records import insert_record

                    member_doc = site.get_doc(
                        {
                            "doctype": "Idpass Organization Member",
                            "organization": self.name,
                            "user": self._data["owner_user"],
                            "role": "Admin",
                        }
                    )
                    insert_record(member_doc)

            def save(self) -> None:
                if self._row is None:
                    raise site.DoesNotExistError("Kayıt bulunamadı")
                self.validate()
                if not site.has_permission(self.doctype, ptype="write", doc=self.name, user=site.session.user):
                    raise site.PermissionError("Güncelleme yetkiniz yok")
                for key, value in self._data.items():
                    if key not in ("doctype", "name", "owner", "keycloak_id"):
                        self._row[key] = value

        if isinstance(arg1, dict):
            doc = FakeDoc(arg1)
            for k, v in arg1.items():
                if k not in ("doctype", "name", "owner"):
                    setattr(doc, k, v)
            return doc

        rows = self._find(arg1, {"name": arg2})
        if not rows:
            raise self.DoesNotExistError("Kayıt bulunamadı")
        row = rows[0]
        doc = FakeDoc({"doctype": arg1, **row}, existing_row=row)
        for k, v in row.items():
            if k not in ("doctype", "name", "owner"):
                setattr(doc, k, v)
        return doc


class MemoryRealmKeycloak:
    """In-memory Keycloak realm admin client stand-in (separate per realm)."""

    def __init__(self, prefix: str):
        self.prefix = prefix
        self.clients: dict[str, dict] = {}
        self._seq = 0

    def find_clients(self, client_id: str) -> list[dict]:
        return [
            json.loads(json.dumps(item))
            for item in self.clients.values()
            if item["clientId"] == client_id
        ]

    def create_client(self, representation: dict) -> None:
        if any(c["clientId"] == representation["clientId"] for c in self.clients.values()):
            raise client_sync.ClientExists()
        self._seq += 1
        uuid = f"{self.prefix}-{self._seq}"
        self.clients[uuid] = {**json.loads(json.dumps(representation)), "id": uuid}

    def update_client(self, uuid: str, representation: dict) -> None:
        # Like Keycloak 26: a field that is not sent keeps its value.
        self.clients[uuid] = {**self.clients[uuid], **json.loads(json.dumps(representation)), "id": uuid}

    def has_client_id(self, client_id: str) -> bool:
        return any(c["clientId"] == client_id for c in self.clients.values())


class RealmDirectory:
    def __init__(self, realms: dict, test_kc: MemoryRealmKeycloak, live_kc: MemoryRealmKeycloak):
        self._by_issuer = {
            realms["test"].issuer: test_kc,
            realms["live"].issuer: live_kc,
        }

    def client_exists(self, realm, client_id: str) -> bool:
        kc = self._by_issuer.get(realm.issuer)
        return kc.has_client_id(client_id) if kc is not None else False


@contextlib.contextmanager
def patched_frappe(site: IsolatedFrappeSite):
    doc_module = types.ModuleType("frappe.model.document")

    class Document:
        pass

    doc_module.Document = Document
    model_module = types.ModuleType("frappe.model")
    model_module.document = doc_module

    saved_records = sys.modules.pop("control.idpass_cloud.records", None)
    try:
        with (
            patch.dict(
                "sys.modules",
                {
                    "frappe": site,
                    "frappe.model": model_module,
                    "frappe.model.document": doc_module,
                },
            ),
            patch.object(organizations, "_frappe", site),
            patch.object(applications, "_frappe", site),
            patch.object(callbacks, "_frappe", site),
            patch.object(console, "_frappe", site),
            patch.object(snippet, "_frappe", site),
            patch.object(client_sync, "_frappe", site),
            patch.object(environments, "_frappe", site),
            patch.object(
                client_sync.KeycloakClientAdmin,
                "from_frappe",
                lambda environment, *_args, **_kwargs: site.keycloak[environment],
            ),
            patch.object(team, "_frappe", site),
        ):
            importlib.import_module("control.idpass_cloud.records")
            yield
    finally:
        sys.modules.pop("control.idpass_cloud.records", None)
        if saved_records is not None:
            sys.modules["control.idpass_cloud.records"] = saved_records


class IdP272Test(unittest.TestCase):
    def setUp(self):
        self.site = IsolatedFrappeSite()
        self.site.add_user(OWNER_ADA, subject=OWNER_ADA_SUB, roles=())
        self.site.add_user(OWNER_BORA, subject=OWNER_BORA_SUB, roles=())
        self.site.add_user(LIMITED_DEV, subject="kc-sub-ada-dev-0003", roles=())
        self.site.add_user(SYSTEM_ADMIN, subject="kc-sub-sys-admin-0004", roles=("System Manager",))
        self.realms = environments.load_realms(
            {
                "test": {"url": REALM_CONFIG["test"]["url"], "realm": REALM_CONFIG["test"]["realm"]},
                "live": {"url": REALM_CONFIG["live"]["url"], "realm": REALM_CONFIG["live"]["realm"]},
            }
        )
        self.test_kc = self.site.keycloak["test"]
        self.live_kc = self.site.keycloak["live"]
        self.directory = RealmDirectory(self.realms, self.test_kc, self.live_kc)

    def _seed_api_keys(self, organization: str) -> None:
        self.site.tables["Idpass API Key"].extend(
            [
                {
                    "name": "key-test-1",
                    "owner": SYSTEM_ADMIN,
                    "organization": organization,
                    "environment": "test",
                    "key_hash": environments.hash_key(TEST_KEY),
                    "enabled": 1,
                },
                {
                    "name": "key-live-1",
                    "owner": SYSTEM_ADMIN,
                    "organization": organization,
                    "environment": "live",
                    "key_hash": environments.hash_key(LIVE_KEY),
                    "enabled": 1,
                },
            ]
        )

    def test_id_p272_a_owner_switches_app_to_live_and_keeps_redirect_and_environment_on_relogin(self):
        with patched_frappe(self.site):
            # 1. Sign in as the customer organization owner (no System Manager role).
            self.site.sign_in(OWNER_ADA)
            self.assertNotIn("System Manager", self.site.get_roles())
            self.assertFalse(can_manage())

            org = organizations.create_organization(organization_name="Ada Yazılım")
            org_id = org["name"]
            self._seed_api_keys(org_id)

            # Register the application in "test" (deneme) and save its HTTPS return address.
            created = applications.register(organization=org_id, application_name="Portal")
            client_id = created["client_id"]
            self.assertEqual(created["environment"], "test")

            added = callbacks.add(client_id=client_id, redirect_uri=PORTAL_CALLBACK)
            self.assertEqual(added["status"], "added")

            # A separate sync changes nothing in the test realm, and the test connection works.
            synced_test = client_sync.sync_application(
                {"client_id": client_id},
                session=client_sync.FrappeSessionUser(self.site),
                access=client_sync.FrappeApplicationAccess(self.site),
                store=client_sync.FrappeSyncStore(self.site),
                keycloak=self.test_kc,
                check_redirect=client_sync._registered_redirect,
            )
            # Saving the address has already created the client.
            self.assertEqual(synced_test["status"], "unchanged")
            self.assertEqual(
                environments.connection_for(
                    TEST_KEY,
                    {"client_id": client_id},
                    keys=environments.FrappeKeyStore(self.site),
                    applications=environments.FrappeApplicationStore(self.site),
                    realms=self.realms,
                    directory=self.directory,
                )["environment"],
                "test",
            )

            # 2. Switch the application from test ("deneme") to live ("canlı") settings.
            switched = applications.set_environment(client_id=client_id, environment="live")
            self.assertEqual(
                switched,
                {
                    "organization": org_id,
                    "application_name": "Portal",
                    "client_id": client_id,
                    "public_client": True,
                    "environment": "live",
                    "redirect_uris": [PORTAL_CALLBACK],
                },
            )

            # Repeating the same live switch is idempotent and keeps the saved address.
            repeated = applications.set_environment(client_id=client_id, environment="live")
            self.assertEqual(repeated, switched)

            # Syncing now targets the live realm cleanly without failing on the old test keycloak_id.
            synced_live = client_sync.sync_application(
                {"client_id": client_id},
                session=client_sync.FrappeSessionUser(self.site),
                access=client_sync.FrappeApplicationAccess(self.site),
                store=client_sync.FrappeSyncStore(self.site),
                keycloak=self.live_kc,
                check_redirect=client_sync._registered_redirect,
            )
            # Saving the address has already created the client.
            self.assertEqual(synced_live["status"], "unchanged")

            # A test key is now refused on the live application, while a live key connects to the live realm.
            with self.assertRaises(environments.EnvironmentMismatch):
                environments.connection_for(
                    TEST_KEY,
                    {"client_id": client_id},
                    keys=environments.FrappeKeyStore(self.site),
                    applications=environments.FrappeApplicationStore(self.site),
                    realms=self.realms,
                    directory=self.directory,
                )
            live_conn = environments.connection_for(
                LIVE_KEY,
                {"client_id": client_id},
                keys=environments.FrappeKeyStore(self.site),
                applications=environments.FrappeApplicationStore(self.site),
                realms=self.realms,
                directory=self.directory,
            )
            self.assertEqual(
                live_conn,
                {
                    "environment": "live",
                    "issuer": "https://id.idpass.example/realms/idpass",
                    "client_id": client_id,
                },
            )

            # 3. Sign out completely, then sign back in with a fresh customer session.
            self.site.sign_out()
            with self.assertRaises(self.site.PermissionError):
                applications.application(client_id=client_id)

            self.site.sign_in(OWNER_ADA)
            self.assertNotIn("System Manager", self.site.get_roles())

            # Both the return address and the live environment selection are preserved on re-login.
            reloaded = applications.application(client_id=client_id)
            self.assertEqual(
                reloaded,
                {
                    "organization": org_id,
                    "application_name": "Portal",
                    "client_id": client_id,
                    "public_client": True,
                    "environment": "live",
                    "redirect_uris": [PORTAL_CALLBACK],
                },
            )

            listed = console.applications()
            self.assertEqual(
                listed,
                {
                    "organizations": [
                        {
                            "organization": org_id,
                            "applications": [
                                {
                                    "client_id": client_id,
                                    "application_name": "Portal",
                                    "environment": "live",
                                }
                            ],
                        }
                    ]
                },
            )

            live_example = snippet.example(
                client_id=client_id, environment="live", language="javascript"
            )
            self.assertEqual(live_example["environment"], "live")
            self.assertEqual(live_example["redirect_uri"], PORTAL_CALLBACK)
            self.assertEqual(live_example["realm"], "idpass")
            with self.assertRaises(self.site.ValidationError):
                snippet.example(client_id=client_id, environment="test", language="javascript")

            # Also verify switching a second trial app to live while supplying redirect_uri in one step.
            second = applications.register(organization=org_id, application_name="Magaza")
            switched_with_uri = applications.set_environment(
                client_id=second["client_id"],
                environment="live",
                redirect_uri=PORTAL_LIVE_CALLBACK,
            )
            self.assertEqual(switched_with_uri["environment"], "live")
            self.assertEqual(switched_with_uri["redirect_uris"], [PORTAL_LIVE_CALLBACK])

            self.site.sign_out()
            self.site.sign_in(OWNER_ADA)
            second_reloaded = applications.application(client_id=second["client_id"])
            self.assertEqual(second_reloaded["environment"], "live")
            self.assertEqual(second_reloaded["redirect_uris"], [PORTAL_LIVE_CALLBACK])

    def test_id_p272_b_customer_needs_no_system_manager_and_unauthorized_or_invalid_switches_are_refused(self):
        # Keycloak portal client configuration also requires no system admin role for customer login.
        realm_meta = json.loads(KEYCLOAK_JSON.read_text(encoding="utf-8"))
        portal_clients = [c for c in realm_meta["clients"] if c["clientId"] == "idpass-portal"]
        self.assertEqual(len(portal_clients), 1)
        self.assertTrue(portal_clients[0]["publicClient"])
        self.assertEqual(portal_clients[0]["attributes"]["pkce.code.challenge.method"], "S256")

        with patched_frappe(self.site):
            self.site.sign_in(OWNER_ADA)
            self.assertFalse(can_manage())
            ada_org = organizations.create_organization(organization_name="Ada Yazılım")["name"]
            trial_app = applications.register(organization=ada_org, application_name="Portal")
            client_id = trial_app["client_id"]

            # Switching to live without any saved or provided HTTPS return address is refused.
            with self.assertRaises(self.site.ValidationError):
                applications.set_environment(client_id=client_id, environment="live")
            self.assertEqual(applications.application(client_id=client_id)["environment"], "test")

            # Add valid HTTPS return address on the trial app, and invite a limited developer (ID-207).
            callbacks.add(client_id=client_id, redirect_uri=PORTAL_CALLBACK)
            team.invite(client_id=client_id, email=LIMITED_DEV)

            self.site.sign_in(LIMITED_DEV)
            team.accept(client_id=client_id)
            # Limited developer manages connection callbacks, but cannot switch organization app environment to live.
            with self.assertRaises(self.site.PermissionError):
                applications.set_environment(client_id=client_id, environment="live")

            # Foreign organization owner cannot read or switch Ada's application (same refusal as missing app).
            self.site.sign_in(OWNER_BORA)
            organizations.create_organization(organization_name="Bora Yazılım")
            with self.assertRaises(self.site.PermissionError) as foreign_err:
                applications.set_environment(client_id=client_id, environment="live")
            with self.assertRaises(self.site.PermissionError) as missing_err:
                applications.set_environment(client_id="idpass-" + "f" * 32, environment="live")
            self.assertEqual(str(foreign_err.exception), str(missing_err.exception))
            with self.assertRaises(self.site.PermissionError):
                applications.application(client_id=client_id)

            # System Manager (platform operator, read-only per ID-P220) cannot switch customer's app either.
            self.site.sign_in(SYSTEM_ADMIN)
            self.assertTrue(can_manage())
            with self.assertRaises(self.site.PermissionError):
                applications.set_environment(client_id=client_id, environment="live")

            # Signed-out Guest is refused.
            self.site.sign_out()
            with self.assertRaises(self.site.PermissionError):
                applications.set_environment(client_id=client_id, environment="live")

            # Invalid redirect URIs and forbidden extra fields are rejected before changing anything.
            self.site.sign_in(OWNER_ADA)
            for bad_uri in ("https://*.ada.example/geri", "http://portal.ada.example/geri", ""):
                with self.assertRaises(self.site.ValidationError):
                    applications.set_environment(
                        client_id=client_id, environment="live", redirect_uri=bad_uri
                    )
            for extra in (
                {"organization": ada_org},
                {"owner": OWNER_BORA},
                {"keycloak_id": "kc-1"},
                {"role": "System Manager"},
            ):
                with self.assertRaises(self.site.ValidationError):
                    applications.set_environment(client_id=client_id, environment="live", **extra)

            # Still in test with its original saved return address untouched.
            still_test = applications.application(client_id=client_id)
            self.assertEqual(still_test["environment"], "test")
            self.assertEqual(still_test["redirect_uris"], [PORTAL_CALLBACK])

            # Duplicate live application name in the same organization is refused with DuplicateEntryError (Conflict).
            applications.register(organization=ada_org, application_name="Portal", environment="live")
            with self.assertRaises(self.site.DuplicateEntryError):
                applications.set_environment(
                    client_id=client_id,
                    environment="live",
                    redirect_uri=PORTAL_LIVE_CALLBACK,
                )
            after_conflict = applications.application(client_id=client_id)
            self.assertEqual(after_conflict["environment"], "test")
            self.assertEqual(after_conflict["redirect_uris"], [PORTAL_CALLBACK])

            # Once an application is live, downgrading it back to test is refused (ID-146).
            other_trial = applications.register(organization=ada_org, application_name="Panel")
            applications.set_environment(
                client_id=other_trial["client_id"],
                environment="live",
                redirect_uri=PORTAL_LIVE_CALLBACK,
            )
            with self.assertRaises(self.site.ValidationError):
                applications.set_environment(client_id=other_trial["client_id"], environment="test")
            self.assertEqual(
                applications.application(client_id=other_trial["client_id"])["environment"],
                "live",
            )

    def test_fail_closed_when_store_drops_redirect_or_keeps_stale_keycloak_id(self):
        client_id = "idpass-" + "9" * 32

        class Session:
            def current_user(self):
                return OWNER_ADA

        class Access:
            def has_read_permission(self, user, organization):
                return (user, organization) == (OWNER_ADA, "ORG-ADA")

            def has_write_permission(self, user, organization):
                return (user, organization) == (OWNER_ADA, "ORG-ADA")

            def is_admin_member(self, user, organization):
                return (user, organization) == (OWNER_ADA, "ORG-ADA")

        class BrokenStore:
            def __init__(self, *, drop_redirect=False, keep_keycloak_id=False, bad_redirect=False):
                self.drop_redirect = drop_redirect
                self.keep_keycloak_id = keep_keycloak_id
                self.redirects = ["http://insecure.ada.example/cb"] if bad_redirect else [PORTAL_CALLBACK]
                self.record = {
                    "organization": "ORG-ADA",
                    "application_name": "Portal",
                    "name_key": "portal",
                    "client_id": client_id,
                    "public_client": 1,
                    "environment": "test",
                    "keycloak_id": "kc-test-old",
                }

            def lock_organization(self, organization):
                return organization == "ORG-ADA"

            def lock_application(self, cid):
                return cid == client_id

            def has_application(self, organization, key, environment):
                return False

            def get_application(self, cid):
                return dict(self.record) if cid == client_id else None

            def list_redirects(self, cid):
                return list(self.redirects)

            def add_redirect(self, cid, uri):
                self.redirects.append(uri)

            def set_environment(self, cid, environment):
                self.record["environment"] = environment
                if not self.keep_keycloak_id:
                    self.record["keycloak_id"] = None
                if self.drop_redirect:
                    self.redirects.clear()

        for kwargs in ({"drop_redirect": True}, {"keep_keycloak_id": True}, {"bad_redirect": True}):
            with self.subTest(**kwargs), self.assertRaises(applications.SaveFailed):
                applications.set_application_environment(
                    {"client_id": client_id, "environment": "live"},
                    session=Session(),
                    access=Access(),
                    store=BrokenStore(**kwargs),
                )

        with self.assertRaises(applications.ReadFailed):
            applications.get_application(
                {"client_id": client_id},
                session=Session(),
                access=Access(),
                store=BrokenStore(bad_redirect=True),
            )


if __name__ == "__main__":
    unittest.main()
