"""ID-142: the organization owner comes only from the verified session."""

import pathlib
import sys
import unittest
from types import ModuleType, SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.organizations import (
    FrappeOrganizationStore,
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


class FakeDoc(dict):
    """Like a Frappe document right after insert: the Int default is still the text "10000"."""

    def __init__(self, values, frappe_module):
        super().__init__(values, free_monthly_users="10000")
        self.name = None
        self._frappe = frappe_module

    def insert(self):
        self.name = f"ORG-{len(self._frappe.rows) + 1}"
        row = {"name": self.name, **self, "free_monthly_users": 10000}
        row.pop("doctype")
        row = self._frappe.on_write(row)
        if row is not None:
            self._frappe.rows.append(row)


class FakeFrappeDb:
    """Keeps the stored rows. Integer columns come back as integers, like a real database."""

    def __init__(self, on_write=lambda row: row):
        self.rows = []
        self.on_write = on_write
        self.db = SimpleNamespace(get_value=self.get_value, commit=lambda: None)

    def get_doc(self, values):
        return FakeDoc(values, self)

    def get_value(self, doctype, filters, fields, as_dict=False, for_update=False):
        if doctype == "User":
            return filters
        for row in self.rows:
            if all(row.get(key) == value for key, value in filters.items()):
                return {field: row.get(field) for field in fields}
        return None


def fake_records():
    module = ModuleType("control.idpass_cloud.records")
    module.insert_record = lambda doc: doc.insert()
    return mock.patch.dict(sys.modules, {"control.idpass_cloud.records": module})


class FrappeOrganizationStoreTest(unittest.TestCase):
    def start(self, module):
        with fake_records():
            return register_organization(
                {"organization_name": "Ada"},
                session=Session(),
                store=FrappeOrganizationStore(module),
            )

    def test_id_p221_first_start_reads_saved_record_back(self):
        module = FakeFrappeDb()
        first = self.start(module)
        self.assertTrue(first["created"])
        self.assertEqual(first["name"], "ORG-1")
        self.assertEqual(first["free_monthly_users"], 10000)

        again = self.start(module)
        self.assertFalse(again["created"])
        self.assertEqual(again["name"], "ORG-1")
        self.assertEqual(again["free_monthly_users"], 10000)
        self.assertEqual(len(module.rows), 1)

    def test_id_p221_lost_other_or_broken_saved_record_is_rejected(self):
        for label, on_write in [
            ("lost", lambda row: None),
            ("other number", lambda row: {**row, "name": "ORG-9"}),
            ("other owner", lambda row: {**row, "owner_subject": B_SUBJECT}),
            ("other name", lambda row: {**row, "organization_name": "Bora"}),
            ("broken users", lambda row: {**row, "free_monthly_users": "abc"}),
            ("negative users", lambda row: {**row, "free_monthly_users": -1}),
        ]:
            with self.subTest(label):
                with self.assertRaises(SaveFailed):
                    self.start(FakeFrappeDb(on_write))


if __name__ == "__main__":
    unittest.main()
