"""The panel shows organization names and invitations of the person's own organizations only."""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud import console, team

USER = "ada@example.test"
APP = "idpass-" + "a" * 32
FOREIGN = "idpass-" + "b" * 32


class Session:
    def __init__(self, user=USER):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def member_organizations(self, user):
        return ["ORG-ADA", "ORG-OLD"] if user == USER else []

    def can_read_organization(self, user, organization):
        return (user, organization) == (USER, "ORG-ADA")

    def is_owner(self, user, organization):
        return (user, organization) == (USER, "ORG-ADA")


class Organizations:
    def __init__(self, rows=None):
        self.rows = rows
        self.asked = []

    def organizations_of(self, names):
        self.asked.append(names)
        return self.rows if self.rows is not None else [
            {"name": "ORG-ADA", "organization_name": "Ada Yazılım", "owner_user": USER}
        ]


class Invitations:
    def __init__(self, rows=None):
        self.rows = rows
        self.asked = []

    def application_organization(self, client_id):
        return {APP: "ORG-ADA", FOREIGN: "ORG-BORA"}.get(client_id)

    def invitations_of(self, client_id, organization):
        self.asked.append((client_id, organization))
        return self.rows if self.rows is not None else [
            {"client_id": APP, "organization": "ORG-ADA", "user": "dev@example.test", "status": "Invited"}
        ]


def organizations(body=None, session=None, store=None):
    return console.list_organizations(
        body if body is not None else {}, session=session or Session(), access=Access(), store=store or Organizations()
    )


def invitations(body, session=None, store=None):
    return team.list_invitations(body, session=session or Session(), access=Access(), store=store or Invitations())


class OrganizationsTest(unittest.TestCase):
    def test_only_readable_memberships_are_listed_with_their_names(self):
        store = Organizations()
        self.assertEqual(
            organizations(store=store),
            {
                "organizations": [
                    {"organization": "ORG-ADA", "organization_name": "Ada Yazılım", "can_manage": True}
                ],
                "invitation_path": "/invitations",
            },
        )
        self.assertEqual(store.asked, [["ORG-ADA"]])

    def test_a_person_without_an_organization_gets_an_empty_list(self):
        store = Organizations()
        self.assertEqual(organizations(session=Session("bora@example.test"), store=store)["organizations"], [])
        self.assertEqual(store.asked, [])

    def test_a_foreign_row_fails_the_whole_answer(self):
        rows = [{"name": "ORG-BORA", "organization_name": "Bora", "owner_user": "bora@example.test"}]
        with self.assertRaises(console.ReadFailed):
            organizations(store=Organizations(rows))

    def test_guest_and_extra_fields_are_refused(self):
        with self.assertRaises(console.NotSignedIn):
            organizations(session=Session("Guest"))
        with self.assertRaises(console.InvalidRequest):
            organizations({"user": "bora@example.test"})


class InvitationsTest(unittest.TestCase):
    def test_the_owner_sees_the_invitations_of_one_application(self):
        self.assertEqual(
            invitations({"client_id": APP}),
            {"client_id": APP, "invitations": [{"email": "dev@example.test", "status": "Invited", "email_failed": False}]},
        )

    def test_a_foreign_and_a_missing_application_get_the_same_answer_before_any_read(self):
        store = Invitations()
        messages = set()
        for client_id in (FOREIGN, "idpass-" + "c" * 32):
            with self.assertRaises(team.PermissionDenied) as caught:
                invitations({"client_id": client_id}, store=store)
            messages.add(str(caught.exception))
        self.assertEqual((len(messages), store.asked), (1, []))

    def test_a_foreign_row_fails_the_whole_answer(self):
        rows = [{"client_id": FOREIGN, "organization": "ORG-BORA", "user": "x@example.test", "status": "Invited"}]
        with self.assertRaises(team.ReadFailed):
            invitations({"client_id": APP}, store=Invitations(rows))

    def test_a_member_who_is_not_the_owner_is_refused(self):
        with self.assertRaises(team.PermissionDenied):
            invitations({"client_id": APP}, session=Session("member@example.test"))


if __name__ == "__main__":
    unittest.main()
