"""ID-143: an application is registered only under an organization the caller administers."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.applications import (
    CLIENT_ID,
    Conflict,
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    SaveFailed,
    register_application,
)

ADMIN = "yonetici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"


class Session:
    def __init__(self, user=ADMIN):
        self.user = user

    def current_user(self):
        if isinstance(self.user, Exception):
            raise self.user
        return self.user


class Access:
    def __init__(self, write=((ADMIN, ADA),), admin=((ADMIN, ADA),)):
        self.write = set(write)
        self.admin = set(admin)

    def has_write_permission(self, user, organization):
        return (user, organization) in self.write

    def is_admin_member(self, user, organization):
        return (user, organization) in self.admin


class MemoryStore:
    def __init__(self, organizations=(ADA, BORA)):
        self.organizations = set(organizations)
        self.records = []
        self.locked = []

    def lock_organization(self, organization):
        self.locked.append(organization)
        return organization in self.organizations

    def has_application(self, organization, key, environment):
        return any(
            r["organization"] == organization
            and r["name_key"] == key
            and r.get("environment", "test") == environment
            for r in self.records
        )

    def client_id_taken(self, client_id):
        return any(r["client_id"] == client_id for r in self.records)

    def insert(self, **record):
        self.records.append(dict(record))
        return dict(record)


def tokens(*values):
    items = iter(values)
    return lambda: next(items)


class Id143Test(unittest.TestCase):
    def test_id_143_a_one_portal_with_public_client_id(self):
        store = MemoryStore()
        result = register_application(
            {"organization": ADA, "application_name": "Portal"},
            session=Session(),
            access=Access(),
            store=store,
        )
        self.assertEqual(result["organization"], ADA)
        self.assertEqual(result["application_name"], "Portal")
        self.assertTrue(result["public_client"])
        self.assertRegex(result["client_id"], CLIENT_ID)
        self.assertFalse(any("secret" in key for key in result))
        self.assertEqual(len(store.records), 1)
        self.assertEqual(store.records[0]["organization"], ADA)

        # A second Portal in Ada is refused. Ada keeps one Portal.
        for name in ["Portal", "portal", " PORTAL "]:
            with self.assertRaises(Conflict):
                register_application(
                    {"organization": ADA, "application_name": name},
                    session=Session(),
                    access=Access(),
                    store=store,
                )
        self.assertEqual(len(store.records), 1)

    def test_environment_is_selected_by_the_admin_at_creation(self):
        for target in ("live", "test"):
            store = MemoryStore()
            result = register_application(
                {"organization": ADA, "application_name": "Portal", "environment": target},
                session=Session(), access=Access(), store=store,
            )
            self.assertEqual(store.records[0]["environment"], target)
            self.assertEqual(result["environment"], target)
        with self.assertRaises(InvalidRequest):
            register_application(
                {"organization": ADA, "application_name": "Portal", "environment": "misc"},
                session=Session(), access=Access(), store=MemoryStore(),
            )

    def test_id_143_b_same_admin_cannot_register_under_bora(self):
        store = MemoryStore()
        with self.assertRaises(PermissionDenied):
            register_application(
                {"organization": BORA, "application_name": "Portal"},
                session=Session(),
                access=Access(),
                store=store,
            )
        self.assertEqual(store.records, [])

    def test_both_write_permission_and_membership_are_required(self):
        for access in [Access(write=()), Access(admin=())]:
            store = MemoryStore()
            with self.assertRaises(PermissionDenied):
                register_application(
                    {"organization": ADA, "application_name": "Portal"},
                    session=Session(),
                    access=access,
                    store=store,
                )
            self.assertEqual(store.records, [])

    def test_missing_organization_gets_same_answer(self):
        store = MemoryStore(organizations=())
        with self.assertRaises(PermissionDenied) as caught:
            register_application(
                {"organization": ADA, "application_name": "Portal"},
                session=Session(),
                access=Access(),
                store=store,
            )
        self.assertEqual(str(caught.exception), "Bu kurum için yetkiniz yok")

    def test_caller_cannot_choose_client_id_or_secret(self):
        for extra in [
            {"client_id": "idpass-" + "0" * 32},
            {"client_secret": "x"},
            {"owner": ADMIN},
        ]:
            store = MemoryStore()
            with self.assertRaises(InvalidRequest):
                register_application(
                    {"organization": ADA, "application_name": "Portal", **extra},
                    session=Session(),
                    access=Access(),
                    store=store,
                )
            self.assertEqual(store.records, [])

    def test_same_name_in_two_organizations_gets_different_ids(self):
        both = ((ADMIN, ADA), (ADMIN, BORA))
        store = MemoryStore()
        access = Access(write=both, admin=both)
        first = register_application(
            {"organization": ADA, "application_name": "Portal"},
            session=Session(),
            access=access,
            store=store,
        )
        second = register_application(
            {"organization": BORA, "application_name": "Portal"},
            session=Session(),
            access=access,
            store=store,
        )
        self.assertNotEqual(first["client_id"], second["client_id"])

    def test_taken_client_id_is_retried(self):
        store = MemoryStore()
        taken = "idpass-" + "a" * 32
        store.records.append(
            {"organization": BORA, "name_key": "x", "client_id": taken}
        )
        fresh = "idpass-" + "b" * 32
        result = register_application(
            {"organization": ADA, "application_name": "Portal"},
            session=Session(),
            access=Access(),
            store=store,
            token=tokens(taken, fresh),
        )
        self.assertEqual(result["client_id"], fresh)

    def test_bad_generated_id_is_not_saved(self):
        store = MemoryStore()
        with self.assertRaises(SaveFailed):
            register_application(
                {"organization": ADA, "application_name": "Portal"},
                session=Session(),
                access=Access(),
                store=store,
                token=lambda: "Portal",
            )
        self.assertEqual(store.records, [])

    def test_guest_is_rejected(self):
        for user in ["Guest", "", None, RuntimeError("x")]:
            store = MemoryStore()
            with self.assertRaises(NotSignedIn):
                register_application(
                    {"organization": ADA, "application_name": "Portal"},
                    session=Session(user),
                    access=Access(),
                    store=store,
                )
            self.assertEqual(store.records, [])

    def test_invalid_input_is_rejected(self):
        for body in [
            None,
            {},
            {"organization": ADA},
            {"organization": "../x", "application_name": "Portal"},
            {"organization": ADA, "application_name": "\x07"},
            {"organization": ADA, "application_name": 1},
        ]:
            with self.assertRaises(InvalidRequest):
                register_application(
                    body, session=Session(), access=Access(), store=MemoryStore()
                )


if __name__ == "__main__":
    unittest.main()
