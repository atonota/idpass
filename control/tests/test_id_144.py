"""ID-144: only one exact HTTPS return address is saved for a client."""

import pathlib
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.callbacks import (
    FrappeApplicationAccess,
    InvalidRedirect,
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    SaveFailed,
    add_redirect_uri,
    validate_redirect_uri,
)

OWNER = "sahip@ada.example"
CLIENT = "idpass-" + "a" * 32
OLD = "https://ada.example/eski"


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
    def __init__(self, drop_old=False):
        self.redirects = {CLIENT: [OLD], "idpass-" + "b" * 32: []}
        self.calls = []
        self.drop_old = drop_old

    def lock_application(self, client_id):
        self.calls.append("lock")
        return client_id in self.redirects

    def is_disabled(self, client_id):
        return False

    def list_redirects(self, client_id):
        self.calls.append("list")
        return list(self.redirects[client_id])

    def add_redirect(self, client_id, uri):
        self.calls.append("add")
        if self.drop_old:
            self.redirects[client_id] = []
        self.redirects[client_id].append(uri)


def call(uri, store, session=None, access=None, client=CLIENT):
    return add_redirect_uri(
        {"client_id": client, "redirect_uri": uri},
        session=session or Session(),
        access=access or Access(),
        store=store,
    )


class Id144Test(unittest.TestCase):
    def test_limit_per_application(self):
        store = MemoryStore()
        store.redirects[CLIENT] = [f"https://app.example/cb/{i}" for i in range(49)]
        last = "https://app.example/cb/49"
        call(last, store)
        self.assertEqual(call(last, store)["status"], "exists")
        with self.assertRaises(InvalidRedirect):
            call("https://app.example/cb/50", store)
        self.assertEqual(len(store.redirects[CLIENT]), 50)

    def test_role_alone_does_not_allow_changes_outside_the_organization(self):
        f = Mock()
        f.db.get_value.side_effect = ["APP-PORTAL", "ORG-BORA"]
        f.has_permission.return_value = True
        f.db.exists.return_value = False
        self.assertFalse(
            FrappeApplicationAccess(f).can_manage_application(OWNER, CLIENT)
        )
        f.db.exists.assert_called_once_with(
            "Idpass Organization Member",
            {"organization": "ORG-BORA", "user": OWNER, "role": "Admin"},
        )

    def test_id_144_a_exact_address_is_saved(self):
        store = MemoryStore()
        result = call("https://ada.example/geri", store)
        self.assertEqual(result["status"], "added")
        self.assertEqual(store.redirects[CLIENT], [OLD, "https://ada.example/geri"])
        self.assertEqual(store.redirects["idpass-" + "b" * 32], [])

    def test_id_144_b_wildcard_is_rejected_and_old_addresses_kept(self):
        store = MemoryStore()
        with self.assertRaises(InvalidRedirect):
            call("https://*.example/geri", store)
        self.assertEqual(store.redirects[CLIENT], [OLD])
        self.assertEqual(store.calls, [])

    def test_patterns_and_unclear_addresses_are_rejected(self):
        for uri in [
            "https://ada.example/*",
            "https://ada.example/geri*",
            "https://ada.example/%2A",
            "https://ada.example/%2a/geri",
            "http://ada.example/geri",
            "HTTPS://ada.example/geri",
            "https://ADA.example/geri",
            "https://ada.example/geri#x",
            "https://b@ada.example/geri",
            "https://ada.example",
            "https://ada.example/geri?",
            "https:///geri",
            "https://localhost/geri",
            "https://10.0.0.1/geri",
            "https://[::1]/geri",
            "https://ada.example:0/geri",
            "https://ada.example:0443/geri",
            "https://ada.example:443/geri",
            "https://ada.example:99999/geri",
            "https://ada.example:/geri",
            "https://ada.example/../geri",
            "https://ada.example/%2e%2e/geri",
            "https://ada.example/ge ri",
            "https://ada.example/gerİ",
            "https://ada.example\\@b.example/geri",
            "https://-ada.example/geri",
            "https://ada.example/" + "x" * 2048,
            "",
            None,
            42,
        ]:
            with self.subTest(uri=uri), self.assertRaises(InvalidRedirect):
                validate_redirect_uri(uri)

    def test_exact_addresses_are_accepted_unchanged(self):
        for uri in [
            "https://ada.example/geri",
            "https://giris.ada.example:8443/geri?x=1",
            "https://xn--ad-gka.example/g",
        ]:
            self.assertEqual(validate_redirect_uri(uri), uri)

    def test_caller_without_permission_cannot_add(self):
        for session, access, client in [
            (Session("baskasi@bora.example"), None, CLIENT),
            (None, Access(allowed=()), CLIENT),
            (None, None, "idpass-" + "b" * 32),
            (None, None, "idpass-" + "c" * 32),
        ]:
            store = MemoryStore()
            with self.assertRaises(PermissionDenied):
                call(
                    "https://ada.example/geri",
                    store,
                    session=session,
                    access=access,
                    client=client,
                )
            self.assertEqual(store.redirects[CLIENT], [OLD])
            self.assertNotIn("add", store.calls)

    def test_guest_cannot_add(self):
        store = MemoryStore()
        with self.assertRaises(NotSignedIn):
            call("https://ada.example/geri", store, session=Session("Guest"))
        self.assertEqual(store.calls, [])

    def test_same_address_is_not_saved_twice(self):
        store = MemoryStore()
        result = call(OLD, store)
        self.assertEqual(result["status"], "exists")
        self.assertEqual(store.redirects[CLIENT], [OLD])
        self.assertNotIn("add", store.calls)

    def test_lost_old_address_is_not_success(self):
        with self.assertRaises(SaveFailed):
            call("https://ada.example/geri", MemoryStore(drop_old=True))

    def test_extra_fields_are_rejected(self):
        store = MemoryStore()
        with self.assertRaises(InvalidRequest):
            add_redirect_uri(
                {
                    "client_id": CLIENT,
                    "redirect_uri": "https://ada.example/geri",
                    "redirect_uris": ["*"],
                },
                session=Session(),
                access=Access(),
                store=store,
            )
        self.assertEqual(store.calls, [])


if __name__ == "__main__":
    unittest.main()
