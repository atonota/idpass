"""ID-207: an invited developer manages only the Portal connection, never the subscription."""

import pathlib
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.team import (
    FrappeTeamAccess,
    FrappeTeamStore,
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    SaveFailed,
    accept_invitation,
    can_manage_connection,
    invite_developer,
    require_connection_manager,
    require_subscription_manager,
)

OWNER = "sahip@ada.example"
DEV = "gelistirici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
PORTAL = "idpass-" + "a" * 32
SHOP = "idpass-" + "b" * 32
BORA_APP = "idpass-" + "c" * 32


class Session:
    def __init__(self, user):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def __init__(self, owners=((OWNER, ADA),)):
        self.owners = set(owners)

    def is_owner(self, user, organization):
        return (user, organization) in self.owners


class Store:
    def __init__(self):
        self.apps = {PORTAL: ADA, SHOP: ADA, BORA_APP: BORA}
        self.grants = {}
        self.plans = {ADA: "paid-monthly"}

    def application_organization(self, client_id):
        return self.apps.get(client_id)

    def save_invitation(self, *, client_id, organization, email, scope):
        grant = self.grants.setdefault(
            (client_id, email),
            {
                "client_id": client_id,
                "organization": organization,
                "email": email,
                "scope": scope,
                "status": "Invited",
            },
        )
        return dict(grant)

    def accept_invitation(self, client_id, user):
        grant = self.grants.get((client_id, user))
        if not grant or grant["status"] != "Invited":
            return False
        grant["status"] = "Accepted"
        return True

    def developer_grant(self, client_id, user):
        grant = self.grants.get((client_id, user))
        return dict(grant) if grant else None


def invite_and_accept(store, access, client_id=PORTAL):
    invite_developer(
        {"client_id": client_id, "email": DEV},
        session=Session(OWNER),
        access=access,
        store=store,
        mail=Mail(),
    )
    accept_invitation({"client_id": client_id}, session=Session(DEV), store=store)


class Mail:
    """The message itself is tested in test_invitation_mail.py."""

    def send(self, *, client_id, organization, email):
        return True


class Id207Test(unittest.TestCase):
    def test_owner_needs_owner_field_and_admin_membership(self):
        f = Mock()
        f.session.user = OWNER
        f.has_permission.return_value = True
        f.db.get_value.return_value = OWNER
        f.db.exists.return_value = True
        self.assertTrue(FrappeTeamAccess(f).is_owner(OWNER, ADA))
        f.db.exists.assert_called_once_with(
            "Idpass Organization Member",
            {"organization": ADA, "user": OWNER, "role": "Admin"},
        )
        f.db.get_value.return_value = DEV
        self.assertFalse(FrappeTeamAccess(f).is_owner(OWNER, ADA))
        f.db.get_value.return_value = OWNER
        f.db.exists.return_value = False
        self.assertFalse(FrappeTeamAccess(f).is_owner(OWNER, ADA))

    def test_grant_is_bound_to_an_actual_authenticated_user(self):
        from control.idpass_cloud.team import is_accepted_developer

        f = Mock()
        f.session.user = DEV
        f.db.get_value.side_effect = [
            {"name": "portal", "organization": ADA},
            {
                "client_id": PORTAL,
                "organization": ADA,
                "scope": "connection",
                "status": "Accepted",
            },
        ]
        self.assertTrue(is_accepted_developer(f, DEV, PORTAL, ADA))
        filters = f.db.get_value.call_args.args[1]
        self.assertEqual(filters["application"], "portal")
        self.assertEqual(filters["accepted_by"], DEV)
        self.assertFalse(is_accepted_developer(f, OWNER, PORTAL, ADA))
        self.assertFalse(is_accepted_developer(f, "Guest", PORTAL, ADA))
        f.db.get_value.side_effect = [
            {"name": "portal", "organization": ADA},
            {
                "client_id": PORTAL,
                "organization": ADA,
                "scope": "connection",
                "status": "Invited",
            },
        ]
        self.assertFalse(is_accepted_developer(f, DEV, PORTAL, ADA))

    def test_another_account_cannot_accept_even_if_given_the_email(self):
        f = Mock()
        f.session.user = OWNER
        self.assertFalse(FrappeTeamStore(f).accept_invitation(PORTAL, DEV))
        f.db.set_value.assert_not_called()

    def test_id_207_a_developer_invited_for_portal(self):
        store, access = Store(), Access()
        result = invite_developer(
            {"client_id": PORTAL, "email": DEV},
            session=Session(OWNER),
            access=access,
            store=store,
            mail=Mail(),
        )
        self.assertEqual(
            result,
            {
                "client_id": PORTAL,
                "email": DEV,
                "scope": "connection",
                "status": "Invited",
                "email_queued": True,
            },
        )
        # Not active before the developer accepts.
        self.assertFalse(can_manage_connection(DEV, PORTAL, access=access, store=store))
        accept_invitation({"client_id": PORTAL}, session=Session(DEV), store=store)
        self.assertEqual(
            require_connection_manager(
                {"client_id": PORTAL}, session=Session(DEV), access=access, store=store
            ),
            {"client_id": PORTAL, "scope": "connection"},
        )

    def test_id_207_b_same_member_tries_subscription_update(self):
        store, access = Store(), Access()
        invite_and_accept(store, access)
        with self.assertRaises(PermissionDenied):
            require_subscription_manager(
                {"organization": ADA, "plan": "free"},
                session=Session(DEV),
                access=access,
            )
        self.assertEqual(store.plans[ADA], "paid-monthly")
        # The owner passes the same gate.
        self.assertEqual(
            require_subscription_manager(
                {"organization": ADA}, session=Session(OWNER), access=access
            ),
            {"organization": ADA},
        )

    def test_right_does_not_spread_to_other_applications(self):
        store, access = Store(), Access()
        invite_and_accept(store, access)
        self.assertFalse(can_manage_connection(DEV, SHOP, access=access, store=store))
        self.assertFalse(
            can_manage_connection(DEV, BORA_APP, access=access, store=store)
        )
        with self.assertRaises(PermissionDenied):
            require_connection_manager(
                {"client_id": SHOP}, session=Session(DEV), access=access, store=store
            )

    def test_developer_cannot_invite_others(self):
        store, access = Store(), Access()
        invite_and_accept(store, access)
        with self.assertRaises(PermissionDenied):
            invite_developer(
                {"client_id": PORTAL, "email": "baska@ada.example"},
                session=Session(DEV),
                access=access,
                store=store,
                mail=Mail(),
            )
        self.assertNotIn((PORTAL, "baska@ada.example"), store.grants)

    def test_owner_of_other_organization_cannot_invite(self):
        store = Store()
        access = Access(owners={(OWNER, ADA), ("sahip@bora.example", BORA)})
        for client_id in (PORTAL, "idpass-" + "f" * 32):
            with self.assertRaises(PermissionDenied) as caught:
                invite_developer(
                    {"client_id": client_id, "email": DEV},
                    session=Session("sahip@bora.example"),
                    access=access,
                    store=store,
                    mail=Mail(),
                )
            self.assertEqual(
                str(caught.exception), "Bu uygulamaya geliştirici davet edemezsiniz"
            )
        self.assertEqual(store.grants, {})

    def test_organization_cannot_come_from_request(self):
        store = Store()
        for body in [
            {"client_id": PORTAL, "email": DEV, "organization": BORA},
            {"client_id": PORTAL, "email": DEV, "scope": "organization"},
            {"client_id": PORTAL, "email": DEV, "role": "Owner"},
            {"client_id": PORTAL},
            {"client_id": PORTAL, "email": "not-an-email"},
        ]:
            with self.assertRaises(InvalidRequest):
                invite_developer(
                    body, session=Session(OWNER), access=Access(), store=store, mail=Mail()
                )
        self.assertEqual(store.grants, {})

    def test_only_the_invited_person_can_accept(self):
        store, access = Store(), Access()
        invite_developer(
            {"client_id": PORTAL, "email": DEV},
            session=Session(OWNER),
            access=access,
            store=store,
            mail=Mail(),
        )
        with self.assertRaises(PermissionDenied):
            accept_invitation(
                {"client_id": PORTAL}, session=Session("baska@ada.example"), store=store
            )
        with self.assertRaises(InvalidRequest):
            accept_invitation(
                {"client_id": PORTAL, "user": DEV},
                session=Session("baska@ada.example"),
                store=store,
            )
        self.assertFalse(
            can_manage_connection(
                "baska@ada.example", PORTAL, access=access, store=store
            )
        )

    def test_email_case_is_one_person(self):
        store, access = Store(), Access()
        invite_developer(
            {"client_id": PORTAL, "email": "  Gelistirici@ADA.example "},
            session=Session(OWNER),
            access=access,
            store=store,
            mail=Mail(),
        )
        accept_invitation({"client_id": PORTAL}, session=Session(DEV), store=store)
        self.assertTrue(can_manage_connection(DEV, PORTAL, access=access, store=store))

    def test_wrong_scope_grant_is_not_trusted(self):
        store, access = Store(), Access()
        store.grants[(PORTAL, DEV)] = {
            "client_id": PORTAL,
            "organization": ADA,
            "scope": "organization",
            "status": "Accepted",
        }
        self.assertFalse(can_manage_connection(DEV, PORTAL, access=access, store=store))
        store.grants[(PORTAL, DEV)] = {
            "client_id": PORTAL,
            "organization": BORA,
            "scope": "connection",
            "status": "Accepted",
        }
        self.assertFalse(can_manage_connection(DEV, PORTAL, access=access, store=store))

    def test_failed_save_is_not_success(self):
        store = Store()
        store.save_invitation = lambda **kw: None
        with self.assertRaises(SaveFailed):
            invite_developer(
                {"client_id": PORTAL, "email": DEV},
                session=Session(OWNER),
                access=Access(),
                store=store,
                mail=Mail(),
            )

    def test_guest_is_rejected(self):
        for user in ["Guest", "", None]:
            with self.assertRaises(NotSignedIn):
                require_connection_manager(
                    {"client_id": PORTAL},
                    session=Session(user),
                    access=Access(),
                    store=Store(),
                )
            with self.assertRaises(NotSignedIn):
                require_subscription_manager(
                    {"organization": ADA}, session=Session(user), access=Access()
                )


if __name__ == "__main__":
    unittest.main()
