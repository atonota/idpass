"""ID-148: the panel shows the organization's monthly total and free users left, never another's."""

import pathlib
import sys
import unittest
from datetime import UTC, datetime, timedelta, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.usage import (
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    ReadFailed,
    monthly_usage,
)

ADA_USER = "yonetici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=UTC)


class Session:
    def __init__(self, user=ADA_USER):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def __init__(self, members=None, readers=None):
        self.members = members if members is not None else {ADA_USER: [ADA]}
        self.readers = readers if readers is not None else {(ADA_USER, ADA)}

    def member_organizations(self, user):
        return list(self.members.get(user, []))

    def can_read_usage(self, user, organization):
        return (user, organization) in self.readers


class MemoryStore:
    def __init__(self):
        self.usage = {(ADA, "2026-12"): 8200, (BORA, "2026-12"): 4321}
        self.limits = {ADA: 10000, BORA: 10000}
        self.read = []

    def monthly_active_users(self, organization, month):
        self.read.append(organization)
        return self.usage.get((organization, month), 0)

    def free_user_limit(self, organization):
        self.read.append(organization)
        return self.limits[organization]


def usage(body, store, session=None, access=None, clock=lambda: NOW):
    return monthly_usage(
        body,
        session=session or Session(),
        access=access or Access(),
        store=store,
        clock=clock,
    )


class Id148Test(unittest.TestCase):
    def test_id_148_a_ada_8200_of_10000(self):
        result = usage({}, MemoryStore())
        self.assertEqual(
            result,
            {
                "organization": ADA,
                "month": "2026-12",
                "active_users": 8200,
                "free_limit": 10000,
                "free_remaining": 1800,
            },
        )

    def test_id_148_b_ada_session_asks_for_bora(self):
        store = MemoryStore()
        with self.assertRaises(PermissionDenied) as caught:
            usage({"organization": BORA}, store)
        self.assertNotIn("4321", str(caught.exception))
        self.assertNotIn(BORA, store.read)  # Bora's total was never loaded.

    def test_missing_organization_gets_same_answer(self):
        store = MemoryStore()
        with self.assertRaises(PermissionDenied) as caught:
            usage({"organization": "ORG-YOK"}, store)
        self.assertEqual(str(caught.exception), "Bu kurumun kullanımını göremezsiniz")
        self.assertEqual(store.read, [])

    def test_remaining_never_below_zero(self):
        store = MemoryStore()
        store.usage[(ADA, "2026-12")] = 12500
        self.assertEqual(usage({}, store)["free_remaining"], 0)

    def test_only_totals_are_returned(self):
        result = usage({"organization": ADA}, MemoryStore())
        self.assertEqual(
            set(result),
            {"organization", "month", "active_users", "free_limit", "free_remaining"},
        )

    def test_member_without_read_permission_is_refused(self):
        store = MemoryStore()
        with self.assertRaises(PermissionDenied):
            usage({}, store, access=Access(readers=set()))
        self.assertEqual(store.read, [])

    def test_two_memberships_need_a_choice(self):
        access = Access(
            members={ADA_USER: [ADA, BORA]}, readers={(ADA_USER, ADA), (ADA_USER, BORA)}
        )
        with self.assertRaises(InvalidRequest):
            usage({}, MemoryStore(), access=access)
        self.assertEqual(
            usage({"organization": BORA}, MemoryStore(), access=access)["active_users"],
            4321,
        )

    def test_limit_cannot_come_from_request(self):
        for body in [
            {"free_limit": 99999},
            {"organization": ADA, "month": "2026-01"},
            {"user": "x"},
            "ORG-ADA",
        ]:
            with self.assertRaises(InvalidRequest):
                usage(body, MemoryStore())

    def test_month_is_taken_in_utc(self):
        store = MemoryStore()
        store.usage[(ADA, "2027-01")] = 5
        istanbul_new_year = datetime(
            2027, 1, 1, 1, 0, tzinfo=timezone(timedelta(hours=3))
        )
        self.assertEqual(
            usage({}, store, clock=lambda: istanbul_new_year)["month"], "2026-12"
        )
        with self.assertRaises(ReadFailed):
            usage({}, store, clock=lambda: datetime(2026, 12, 23))

    def test_bad_numbers_are_not_shown(self):
        for bad in [-1, True, "8200", None, 1.5]:
            store = MemoryStore()
            store.usage[(ADA, "2026-12")] = bad
            with self.assertRaises(ReadFailed):
                usage({}, store)

    def test_guest_is_rejected(self):
        for user in ["Guest", "", None]:
            with self.assertRaises(NotSignedIn):
                usage({}, MemoryStore(), session=Session(user))


if __name__ == "__main__":
    unittest.main()
