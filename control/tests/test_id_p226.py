"""ID-P226 (IP-B14): two test organizations, one limited developer, one managed application.

The real Frappe adapters of team, snippet and callbacks run against an in-memory stand-in.
Two isolated test organizations are made: ORG-ADA and ORG-BORA. No real Frappe site,
Keycloak, account or customer data is used. A live Frappe site is not verified here.
"""

import pathlib
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud import callbacks, snippet, team

OWNER_ADA = "sahip@ada.example"
OWNER_BORA = "sahip@bora.example"
DEV = "gelistirici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
PORTAL = "idpass-" + "a" * 32
SHOP = "idpass-" + "b" * 32
BORA_APP = "idpass-" + "c" * 32
APP = "Idpass Application"
DEVELOPER = "Idpass Application Developer"
MEMBER = "Idpass Organization Member"
ORGANIZATION = "Idpass Organization"
REDIRECT = "Idpass Redirect URI"
REALMS = {
    "test": {"url": "https://id.example", "realm": "idpass-test"},
    "live": {"url": "https://id.example", "realm": "idpass"},
}


class LocalFrappe:
    """Holds only the tables these adapters read. Permissions follow organization membership."""

    def __init__(self):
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
            APP: [
                self._app("portal", ADA, PORTAL),
                self._app("shop", ADA, SHOP),
                self._app("bora-app", BORA, BORA_APP),
            ],
            REDIRECT: [
                {"name": "r1", "application": "portal", "redirect_uri": "https://portal.ada.example/cb"},
                {"name": "r2", "application": "shop", "redirect_uri": "https://shop.ada.example/cb"},
                {"name": "r3", "application": "bora-app", "redirect_uri": "https://bora.example/cb"},
            ],
            DEVELOPER: [],
        }
        self.db = SimpleNamespace(
            get_value=self._get_value, exists=self._exists, set_value=self._set_value
        )

    @staticmethod
    def _app(name, organization, client_id):
        return {
            "name": name,
            "organization": organization,
            "client_id": client_id,
            "environment": "test",
            "public_client": 1,
        }

    def _find(self, doctype, filters):
        if isinstance(filters, str):
            filters = {"name": filters}
        return [
            row
            for row in self.tables[doctype]
            if all(row.get(key) == value for key, value in filters.items())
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

    def _set_value(self, doctype, name, values):
        for row in self._find(doctype, name):
            row.update(values)

    def get_all(self, doctype, filters=None, pluck=None, **_):
        rows = self._find(doctype, filters or {})
        return [row.get(pluck) for row in rows] if pluck else [dict(row) for row in rows]

    def has_permission(self, doctype, ptype="read", doc=None, user=None):
        if doctype == ORGANIZATION:
            organization = doc
        else:
            organization = self._get_value(APP, doc, "organization")
        return self._exists(MEMBER, {"organization": organization, "user": user, "role": "Admin"})

    def sign_in(self, user):
        self.session.user = user

    def redirects(self, application):
        return self.get_all(REDIRECT, {"application": application}, pluck="redirect_uri")


class LocalRedirectStore(callbacks.FrappeRedirectStore):
    """The real reads. Only the insert is kept in memory, since records needs a Frappe site."""

    def add_redirect(self, client_id, uri):
        rows = self._frappe.tables[REDIRECT]
        rows.append({"name": f"r{len(rows) + 1}", "application": self._name(client_id), "redirect_uri": uri})


def two_organizations():
    """ORG-ADA invites DEV to PORTAL only. DEV accepts in their own session."""
    f = LocalFrappe()
    f.tables[DEVELOPER].append(
        {
            "name": "d1",
            "application": "portal",
            "client_id": PORTAL,
            "organization": ADA,
            "user": DEV,
            "scope": "connection",
            "status": "Invited",
        }
    )
    f.sign_in(DEV)
    team.accept_invitation({"client_id": PORTAL}, session=team.FrappeSessionUser(f), store=team.FrappeTeamStore(f))
    return f


def read_settings(f, client_id):
    return snippet.setup_snippet(
        {"client_id": client_id, "environment": "test", "language": "javascript"},
        session=snippet.FrappeSessionUser(f),
        access=snippet.FrappeSnippetAccess(f),
        applications=snippet.FrappeApplicationFields(f),
        realms=REALMS,
    )


def add_redirect(f, client_id, uri):
    return callbacks.add_redirect_uri(
        {"client_id": client_id, "redirect_uri": uri},
        session=callbacks.FrappeSessionUser(f),
        access=callbacks.FrappeApplicationAccess(f),
        store=LocalRedirectStore(f),
    )


def connection_gate(f, client_id):
    return team.require_connection_manager(
        {"client_id": client_id},
        session=team.FrappeSessionUser(f),
        access=team.FrappeTeamAccess(f),
        store=team.FrappeTeamStore(f),
    )


class IdP226Test(unittest.TestCase):
    def test_id_p226_a_limited_developer_reads_and_manages_assigned_application(self):
        f = two_organizations()
        self.assertEqual(f.tables[DEVELOPER][0]["status"], "Accepted")

        settings = read_settings(f, PORTAL)
        self.assertEqual(settings["client_id"], PORTAL)
        self.assertEqual(settings["redirect_uri"], "https://portal.ada.example/cb")
        self.assertEqual(connection_gate(f, PORTAL), {"client_id": PORTAL, "scope": "connection"})

        result = add_redirect(f, PORTAL, "https://portal.ada.example/yeni")
        self.assertEqual(result["status"], "added")
        self.assertIn("https://portal.ada.example/yeni", f.redirects("portal"))

    def test_id_p226_b_other_organization_settings_do_not_change(self):
        f = two_organizations()
        bora_before = f.redirects("bora-app")
        shop_before = f.redirects("shop")
        apps_before = [dict(row) for row in f.tables[APP]]

        for client_id in (BORA_APP, SHOP):
            with self.assertRaises(snippet.PermissionDenied):
                read_settings(f, client_id)
            with self.assertRaises(team.PermissionDenied):
                connection_gate(f, client_id)
            with self.assertRaises(callbacks.PermissionDenied):
                add_redirect(f, client_id, "https://saldiri.example/cb")
        with self.assertRaises(team.PermissionDenied):
            team.require_subscription_manager(
                {"organization": BORA}, session=team.FrappeSessionUser(f), access=team.FrappeTeamAccess(f)
            )

        self.assertEqual(f.redirects("bora-app"), bora_before)
        self.assertEqual(f.redirects("shop"), shop_before)
        self.assertEqual(f.tables[APP], apps_before)

        # The owner of ORG-BORA still manages their own application.
        f.sign_in(OWNER_BORA)
        self.assertEqual(read_settings(f, BORA_APP)["client_id"], BORA_APP)
        with self.assertRaises(snippet.PermissionDenied):
            read_settings(f, PORTAL)

    def test_grant_of_another_person_does_not_open_the_application(self):
        f = two_organizations()
        f.sign_in("baska@ada.example")
        with self.assertRaises(snippet.PermissionDenied):
            read_settings(f, PORTAL)
        with self.assertRaises(callbacks.PermissionDenied):
            add_redirect(f, PORTAL, "https://portal.ada.example/baska")
        self.assertNotIn("https://portal.ada.example/baska", f.redirects("portal"))


if __name__ == "__main__":
    unittest.main()
