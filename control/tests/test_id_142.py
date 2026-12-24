"""ID-142: the organization owner comes only from the verified session."""

import pathlib
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.organizations import (
    FrappeSessionOwner,
    InvalidRequest,
    NotSignedIn,
    Owner,
    SaveFailed,
    register_organization,
)

A = Owner(user="a@ada.example", subject="1f0c6a3e-aaaa-4b1c-9d00-000000000001")
B_SUBJECT = "1f0c6a3e-bbbb-4b1c-9d00-000000000002"


class Session:
    def __init__(self, owner=A, error=None):
        self.owner = owner
        self.error = error

    def current_owner(self):
        if self.error:
            raise self.error
        return self.owner


class MemoryStore:
    def __init__(self, tamper=None):
        self.records = []
        self.tamper = tamper

    def insert(self, *, title, owner):
        record = {
            "name": f"ORG-{len(self.records) + 1}",
            "organization_name": title,
            "owner_subject": owner.subject,
            "owner_user": owner.user,
        }
        self.records.append(record)
        return self.tamper(dict(record)) if self.tamper else record


class Id142Test(unittest.TestCase):
    def test_id_142_a_owner_comes_from_session(self):
        store = MemoryStore()
        result = register_organization(
            {"organization_name": "Ada"}, session=Session(), store=store
        )
        self.assertEqual(result["organization_name"], "Ada")
        self.assertEqual(result["owner_subject"], A.subject)
        self.assertEqual(len(store.records), 1)
        self.assertEqual(store.records[0]["owner_subject"], A.subject)
        self.assertEqual(store.records[0]["owner_user"], A.user)

    def test_id_142_b_owner_in_body_is_rejected(self):
        for field, value in [
            ("owner_subject", B_SUBJECT),
            ("owner", "b@bora.example"),
            ("owner_user", "b@bora.example"),
            ("owner_id", B_SUBJECT),
        ]:
            with self.subTest(field=field):
                store = MemoryStore()
                with self.assertRaises(InvalidRequest):
                    register_organization(
                        {"organization_name": "Ada", field: value},
                        session=Session(),
                        store=store,
                    )
                self.assertEqual(store.records, [])

    def test_guest_or_broken_session_writes_nothing(self):
        for session in [
            Session(error=NotSignedIn("x")),
            Session(error=RuntimeError("boom")),
            Session(owner=Owner(user="Guest", subject=A.subject)),
            Session(owner=Owner(user=A.user, subject="")),
            Session(owner=None),
        ]:
            store = MemoryStore()
            with self.assertRaises(NotSignedIn):
                register_organization(
                    {"organization_name": "Ada"}, session=session, store=store
                )
            self.assertEqual(store.records, [])

    def test_invalid_names_are_rejected(self):
        for body in [
            {},
            {"organization_name": ""},
            {"organization_name": "  "},
            {"organization_name": "Ada\x00"},
            {"organization_name": 5},
            {"organization_name": "x" * 141},
            "Ada",
            None,
        ]:
            store = MemoryStore()
            with self.assertRaises(InvalidRequest):
                register_organization(body, session=Session(), store=store)
            self.assertEqual(store.records, [])

    def test_saved_record_with_other_owner_is_not_success(self):
        store = MemoryStore(tamper=lambda r: {**r, "owner_subject": B_SUBJECT})
        with self.assertRaises(SaveFailed):
            register_organization(
                {"organization_name": "Ada"}, session=Session(), store=store
            )

    def test_store_failure_is_not_success(self):
        class Failing:
            def insert(self, **_):
                raise PermissionError("no")

        with self.assertRaises(SaveFailed):
            register_organization(
                {"organization_name": "Ada"}, session=Session(), store=Failing()
            )


def fake_frappe(user, subject):
    calls = []

    def get_value(doctype, filters, field):
        calls.append((doctype, filters, field))
        return subject

    return SimpleNamespace(
        session=SimpleNamespace(user=user), db=SimpleNamespace(get_value=get_value)
    ), calls


class FrappeSessionOwnerTest(unittest.TestCase):
    def test_reads_keycloak_subject_of_session_user(self):
        module, calls = fake_frappe(A.user, A.subject)
        self.assertEqual(FrappeSessionOwner(module).current_owner(), A)
        self.assertEqual(
            calls,
            [
                (
                    "User Social Login",
                    {"parent": A.user, "parenttype": "User", "provider": "keycloak"},
                    "userid",
                )
            ],
        )

    def test_guest_is_rejected(self):
        module, calls = fake_frappe("Guest", A.subject)
        with self.assertRaises(NotSignedIn):
            FrappeSessionOwner(module).current_owner()
        self.assertEqual(calls, [])

    def test_missing_keycloak_link_is_rejected(self):
        module, _ = fake_frappe(A.user, None)
        with self.assertRaises(NotSignedIn):
            FrappeSessionOwner(module).current_owner()


if __name__ == "__main__":
    unittest.main()
