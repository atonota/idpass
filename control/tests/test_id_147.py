"""ID-147: an organization's sign-in methods are saved, but the last method never closes."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.policies import (
    LAST_METHOD_REASON,
    InvalidRequest,
    LastMethodRequired,
    NotSignedIn,
    PermissionDenied,
    SaveFailed,
    save_login_methods,
)

ADMIN = "yonetici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"


class Session:
    def __init__(self, user=ADMIN):
        self.user = user

    def current_user(self):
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
    def __init__(self, google=True, passkey=True):
        self.organizations = {
            ADA: {
                "name": "Ada",
                "owner_subject": "s-1",
                "google": google,
                "passkey": passkey,
            },
            BORA: {
                "name": "Bora",
                "owner_subject": "s-2",
                "google": True,
                "passkey": True,
            },
        }
        self.writes = []

    def lock_organization(self, organization):
        return organization in self.organizations

    def get_methods(self, organization):
        row = self.organizations[organization]
        return {"google": row["google"], "passkey": row["passkey"]}

    def set_methods(self, organization, methods):
        self.writes.append((organization, dict(methods)))
        self.organizations[organization].update(methods)


def save(methods, store, organization=ADA, session=None, access=None, body=None):
    return save_login_methods(
        body
        if body is not None
        else {"organization": organization, "methods": methods},
        session=session or Session(),
        access=access or Access(),
        store=store,
    )


class Id147Test(unittest.TestCase):
    def test_id_147_a_only_google_closed(self):
        store = MemoryStore()
        result = save({"google": False}, store)
        self.assertEqual(result["methods"], {"google": False, "passkey": True})
        self.assertEqual(result["status"], "saved")
        self.assertIs(store.organizations[ADA]["passkey"], True)
        # Identity fields of the organization are not touched.
        self.assertEqual(store.organizations[ADA]["name"], "Ada")
        self.assertEqual(store.organizations[ADA]["owner_subject"], "s-1")

    def test_id_147_b_both_closed_at_once(self):
        store = MemoryStore()
        with self.assertRaises(LastMethodRequired) as caught:
            save({"google": False, "passkey": False}, store)
        self.assertEqual(str(caught.exception), LAST_METHOD_REASON)
        self.assertEqual(caught.exception.kept, {"google": True, "passkey": True})
        self.assertEqual(store.writes, [])
        self.assertEqual(store.get_methods(ADA), {"google": True, "passkey": True})

    def test_closing_the_last_open_method_is_refused(self):
        store = MemoryStore(google=False, passkey=True)
        with self.assertRaises(LastMethodRequired) as caught:
            save({"passkey": False}, store)
        self.assertEqual(caught.exception.kept, {"google": False, "passkey": True})
        self.assertEqual(store.writes, [])

    def test_switching_methods_in_one_request_is_allowed(self):
        store = MemoryStore(google=False, passkey=True)
        result = save({"google": True, "passkey": False}, store)
        self.assertEqual(result["methods"], {"google": True, "passkey": False})

    def test_same_choice_writes_nothing(self):
        store = MemoryStore()
        self.assertEqual(save({"google": True}, store)["status"], "unchanged")
        self.assertEqual(store.writes, [])

    def test_admin_permission_is_required(self):
        for access in [Access(write=()), Access(admin=())]:
            store = MemoryStore()
            with self.assertRaises(PermissionDenied):
                save({"google": False}, store, access=access)
            self.assertEqual(store.writes, [])
        store = MemoryStore()
        with self.assertRaises(PermissionDenied):
            save({"google": False}, store, organization=BORA)
        with self.assertRaises(PermissionDenied):
            save({"google": False}, store, organization="ORG-YOK")
        self.assertEqual(store.writes, [])
        with self.assertRaises(NotSignedIn):
            save({"google": False}, store, session=Session("Guest"))

    def test_strict_input(self):
        store = MemoryStore()
        for body in [
            None,
            {"organization": ADA},
            {"organization": ADA, "methods": {}},
            {"organization": ADA, "methods": {"google": "false"}},
            {"organization": ADA, "methods": {"google": 0}},
            {"organization": ADA, "methods": {"password": True}},
            {
                "organization": ADA,
                "methods": {"google": False},
                "organization_name": "Yeni",
            },
            {"organization": "../x", "methods": {"google": False}},
        ]:
            with self.assertRaises(InvalidRequest):
                save(None, store, body=body)
        self.assertEqual(store.writes, [])

    def test_unreadable_or_unsaved_state_is_not_success(self):
        store = MemoryStore()
        store.get_methods = lambda organization: {"google": 1, "passkey": None}
        with self.assertRaises(SaveFailed):
            save({"google": False}, store)
        self.assertEqual(store.writes, [])

        store = MemoryStore()
        store.set_methods = lambda organization, methods: None  # The write is lost.
        with self.assertRaises(SaveFailed):
            save({"google": False}, store)


if __name__ == "__main__":
    unittest.main()
