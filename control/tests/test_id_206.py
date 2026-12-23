"""ID-206: the panel lists only the user's own applications. Bora's names and counts stay hidden."""

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.console import (  # noqa: E402
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    ReadFailed,
    list_applications,
)

ADA_USER = "gelistirici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"


def cid(ch):
    return "idpass-" + ch * 32


ROWS = [
    {"organization": ADA, "client_id": cid("a"), "application_name": "Portal", "environment": "live"},
    {"organization": ADA, "client_id": cid("b"), "application_name": "Portal Deneme", "environment": "test"},
    {"organization": BORA, "client_id": cid("c"), "application_name": "Bora Gizli", "environment": "live"},
    {"organization": BORA, "client_id": cid("d"), "application_name": "Bora İkinci", "environment": "live"},
    {"organization": BORA, "client_id": cid("e"), "application_name": "Bora Üçüncü", "environment": "test"},
]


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

    def can_read_organization(self, user, organization):
        return (user, organization) in self.readers


class Store:
    def __init__(self, rows=ROWS, leak=False):
        self.rows = rows
        self.leak = leak
        self.asked = []

    def applications_of(self, organizations):
        self.asked.append(list(organizations))
        if self.leak:  # A broken query that ignores the filter.
            return [dict(r) for r in self.rows]
        return [dict(r) for r in self.rows if r["organization"] in organizations]


def run(body, store=None, session=None, access=None):
    return list_applications(body, session=session or Session(), access=access or Access(), store=store or Store())


class Id206Test(unittest.TestCase):
    def test_id_206_a_two_organizations_and_only_ada_membership(self):
        store = Store()
        result = run({}, store)
        self.assertEqual(result, {"organizations": [{
            "organization": ADA,
            "applications": [
                {"client_id": cid("a"), "application_name": "Portal", "environment": "live"},
                {"client_id": cid("b"), "application_name": "Portal Deneme", "environment": "test"},
            ],
        }]})
        self.assertEqual(store.asked, [[ADA]])

    def test_id_206_b_direct_query_for_bora(self):
        store = Store()
        with self.assertRaises(PermissionDenied) as caught:
            run({"organization": BORA}, store)
        self.assertEqual(store.asked, [])  # Bora's applications were never read.
        message = str(caught.exception)
        self.assertNotIn("3", message)
        self.assertNotIn("Bora", message)

    def test_bora_and_missing_organization_look_the_same(self):
        with self.assertRaises(PermissionDenied) as bora:
            run({"organization": BORA})
        with self.assertRaises(PermissionDenied) as missing:
            run({"organization": "ORG-YOK"})
        self.assertEqual(str(bora.exception), str(missing.exception))

    def test_identity_cannot_come_from_request(self):
        for body in [{"user": "sahip@bora.example"}, {"organizations": [BORA]}, {"organization": [BORA]}, "ORG-BORA"]:
            store = Store()
            with self.assertRaises(InvalidRequest):
                run(body, store)
            self.assertEqual(store.asked, [])

    def test_foreign_row_fails_the_whole_answer(self):
        with self.assertRaises(ReadFailed) as caught:
            run({}, Store(leak=True))
        self.assertNotIn("Bora", str(caught.exception))

    def test_no_bora_value_anywhere_in_output(self):
        text = json.dumps(run({}), ensure_ascii=False)
        for hidden in (BORA, "Bora", cid("c"), cid("d"), cid("e")):
            self.assertNotIn(hidden, text)

    def test_member_without_read_permission_sees_nothing(self):
        store = Store()
        result = run({}, store, access=Access(readers=set()))
        self.assertEqual(result, {"organizations": []})
        self.assertEqual(store.asked, [])
        with self.assertRaises(PermissionDenied):
            run({"organization": ADA}, store, access=Access(readers=set()))

    def test_two_own_organizations_are_grouped(self):
        access = Access(members={ADA_USER: [ADA, BORA]}, readers={(ADA_USER, ADA), (ADA_USER, BORA)})
        result = run({}, access=access)
        self.assertEqual([g["organization"] for g in result["organizations"]], [ADA, BORA])
        self.assertEqual(len(result["organizations"][1]["applications"]), 3)
        narrowed = run({"organization": ADA}, access=access)
        self.assertEqual([g["organization"] for g in narrowed["organizations"]], [ADA])

    def test_only_public_fields_are_shown(self):
        rows = [{**ROWS[0], "client_secret": "gizli", "api_key": "idp_x"}]
        app = run({}, Store(rows=rows))["organizations"][0]["applications"][0]
        self.assertEqual(set(app), {"client_id", "application_name", "environment"})

    def test_bad_rows_fail_closed(self):
        for bad in [{**ROWS[0], "environment": "prod"}, {**ROWS[0], "client_id": "x"}, "row",
                    {**ROWS[0], "application_name": ""}]:
            with self.assertRaises(ReadFailed):
                run({}, Store(rows=[bad]))
        with self.assertRaises(ReadFailed):
            run({}, Store(rows=[ROWS[0], ROWS[0]]))

    def test_guest_is_rejected(self):
        for user in ["Guest", "", None]:
            with self.assertRaises(NotSignedIn):
                run({}, session=Session(user))


if __name__ == "__main__":
    unittest.main()
