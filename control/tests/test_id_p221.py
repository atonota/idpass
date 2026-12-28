"""ID-P221 (IP-B09): a new customer opens the first free organization without a card.

The start path is register_organization(), the same code behind the Frappe endpoint
create_organization(). The store below is an isolated stand-in for the Frappe database.
Running the same start again must show the same organization and never create a second one.
"""

import pathlib
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.organizations import (
    FrappeOrganizationStore,
    InvalidRequest,
    Owner,
    SaveFailed,
    register_organization,
)

NEW = Owner(user="yeni@deneme.example", subject="5e2c1a90-0000-4c1d-8e00-0000000000a1")
OTHER = Owner(user="baska@deneme.example", subject="5e2c1a90-0000-4c1d-8e00-0000000000b2")
FREE_MONTHLY_USERS = 10000


class Session:
    def __init__(self, owner):
        self.owner = owner

    def current_owner(self):
        return self.owner


class MemoryStore:
    """Behaves like the Idpass Organization table, including its free default."""

    def __init__(self):
        self.records = []

    def _public(self, record):
        return dict(record)

    def find(self, *, title, owner):
        for record in self.records:
            if record["organization_name"] == title and record["owner_subject"] == owner.subject:
                return self._public(record)
        return None

    def insert(self, *, title, owner):
        record = {
            "name": f"ORG-{len(self.records) + 1}",
            "organization_name": title,
            "owner_subject": owner.subject,
            "owner_user": owner.user,
            "free_monthly_users": FREE_MONTHLY_USERS,
        }
        self.records.append(record)
        return self._public(record)


class IdP221Test(unittest.TestCase):
    def test_id_p221_a_new_customer_sees_own_free_organization_without_card(self):
        store = MemoryStore()
        result = register_organization(
            {"organization_name": "Deneme Kurumu"}, session=Session(NEW), store=store
        )
        self.assertEqual(
            result,
            {
                "name": "ORG-1",
                "organization_name": "Deneme Kurumu",
                "owner_subject": NEW.subject,
                "free_monthly_users": FREE_MONTHLY_USERS,
                "created": True,
            },
        )
        self.assertEqual(len(store.records), 1)

    def test_id_p221_b_same_start_again_does_not_create_second_organization(self):
        store = MemoryStore()
        first = register_organization(
            {"organization_name": "Deneme Kurumu"}, session=Session(NEW), store=store
        )
        again = register_organization(
            {"organization_name": " Deneme Kurumu "}, session=Session(NEW), store=store
        )
        self.assertEqual(again["name"], first["name"])
        self.assertFalse(again["created"])
        self.assertEqual(len(store.records), 1)

        # Another customer with the same name gets a separate organization, never the first one.
        other = register_organization(
            {"organization_name": "Deneme Kurumu"}, session=Session(OTHER), store=store
        )
        self.assertNotEqual(other["name"], first["name"])
        self.assertEqual(other["owner_subject"], OTHER.subject)
        self.assertTrue(other["created"])
        self.assertEqual(len(store.records), 2)

    def test_card_data_is_rejected_and_nothing_is_written(self):
        for field, value in [("card_number", "4242424242424242"), ("card", {"cvc": "123"}), ("plan", "pro")]:
            with self.subTest(field=field):
                store = MemoryStore()
                with self.assertRaises(InvalidRequest):
                    register_organization(
                        {"organization_name": "Deneme Kurumu", field: value},
                        session=Session(NEW),
                        store=store,
                    )
                self.assertEqual(store.records, [])

    def test_existing_record_of_another_owner_is_not_success(self):
        store = MemoryStore()
        store.find = lambda **_: {
            "name": "ORG-9",
            "organization_name": "Deneme Kurumu",
            "owner_subject": OTHER.subject,
            "owner_user": OTHER.user,
            "free_monthly_users": FREE_MONTHLY_USERS,
        }
        with self.assertRaises(SaveFailed):
            register_organization(
                {"organization_name": "Deneme Kurumu"}, session=Session(NEW), store=store
            )
        self.assertEqual(store.records, [])

    def test_lookup_failure_is_not_success(self):
        store = MemoryStore()

        def broken(**_):
            raise RuntimeError("down")

        store.find = broken
        with self.assertRaises(SaveFailed):
            register_organization(
                {"organization_name": "Deneme Kurumu"}, session=Session(NEW), store=store
            )
        self.assertEqual(store.records, [])


class FrappeStoreFindTest(unittest.TestCase):
    def test_find_locks_the_owner_then_reads_own_organization(self):
        calls = []

        def get_value(doctype, filters, fields, **kwargs):
            calls.append((doctype, filters, fields, kwargs))
            if doctype == "User":
                return NEW.user
            return {
                "name": "ORG-1",
                "organization_name": "Deneme Kurumu",
                "owner_subject": NEW.subject,
                "owner_user": NEW.user,
                "free_monthly_users": FREE_MONTHLY_USERS,
            }

        db = SimpleNamespace(get_value=get_value, commit=lambda: calls.append("commit"))
        module = SimpleNamespace(db=db)
        found = FrappeOrganizationStore(module).find(title="Deneme Kurumu", owner=NEW)
        self.assertEqual(found["name"], "ORG-1")
        # The commit ends the old picture of the data. Only the lock may come between it and the search.
        self.assertEqual(calls[1], "commit")
        self.assertEqual(calls[2], ("User", NEW.user, "name", {"for_update": True}))
        self.assertEqual(calls[3][0], "Idpass Organization")
        self.assertEqual(
            calls[3][1],
            {"owner_subject": NEW.subject, "owner_user": NEW.user, "organization_name": "Deneme Kurumu"},
        )

    def test_find_returns_none_when_owner_has_no_organization(self):
        def get_value(doctype, *_args, **_kwargs):
            return NEW.user if doctype == "User" else None

        module = SimpleNamespace(db=SimpleNamespace(get_value=get_value, commit=lambda: None))
        self.assertIsNone(FrappeOrganizationStore(module).find(title="Deneme Kurumu", owner=NEW))


if __name__ == "__main__":
    unittest.main()
