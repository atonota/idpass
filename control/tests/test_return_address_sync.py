"""A saved return address must work at sign-in at once.

The address is written to Keycloak before it is saved. So the saved list never shows an address
that the sign-in service does not know, and a failed try can be repeated safely.
"""

from __future__ import annotations

import http.client
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.idpass_cloud import applications, callbacks, organizations, team
from control.tests.test_id_p272 import IsolatedFrappeSite, patched_frappe

OWNER = "sahip@ada.example"
OTHER_OWNER = "sahip@bora.example"
DEV = "gelistirici@ada.example"
FIRST = "https://portal.ada.example/geri"
SECOND = "https://portal.ada.example/ikinci"


class ReturnAddressSyncTest(unittest.TestCase):
    def setUp(self):
        self.site = IsolatedFrappeSite()
        for index, user in enumerate((OWNER, OTHER_OWNER, DEV)):
            self.site.add_user(user, subject=f"kc-sub-adres-{index}", roles=())
        patched = patched_frappe(self.site)
        patched.__enter__()
        self.addCleanup(patched.__exit__, None, None, None)
        self.client_id = self.register(OWNER, "Ada")

    def register(self, owner, company, name="Portal"):
        self.site.sign_in(owner)
        organization = organizations.create_organization(organization_name=company)["name"]
        return applications.register(organization=organization, application_name=name)["client_id"]

    def client(self, client_id=None, environment="test"):
        found = self.site.keycloak[environment].find_clients(client_id or self.client_id)
        return found[0] if found else None

    def row(self, client_id=None):
        return next(
            r for r in self.site.tables["Idpass Application"] if r["client_id"] == (client_id or self.client_id)
        )

    def saved(self, client_id=None):
        name = self.row(client_id)["name"]
        return [r["redirect_uri"] for r in self.site.tables["Idpass Redirect URI"] if r["application"] == name]

    def on_keycloak(self, method, action, environment="test"):
        """Run `action` once, right before the given Keycloak call."""
        keycloak = self.site.keycloak[environment]
        original = getattr(keycloak, method)

        def wrapped(*args):
            setattr(keycloak, method, original)
            action()
            return original(*args)

        setattr(keycloak, method, wrapped)

    def close(self):
        applications.disable(client_id=self.client_id)
        self.site.db.commit()

    def break_keycloak(self, method, error, environment="test"):
        keycloak = self.site.keycloak[environment]
        original = getattr(keycloak, method)

        def broken(*_args):
            raise error

        setattr(keycloak, method, broken)
        return lambda: setattr(keycloak, method, original)

    def test_an_added_address_is_at_the_sign_in_service_at_once(self):
        self.assertEqual(callbacks.add(client_id=self.client_id, redirect_uri=FIRST)["status"], "added")
        client = self.client()
        self.assertEqual(client["redirectUris"], [FIRST])
        self.assertIs(client["enabled"], True)
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertEqual(self.row()["keycloak_id"], client["id"])
        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(self.client()["redirectUris"], sorted([FIRST, SECOND]))

    def test_an_invited_developer_reaches_only_the_own_application(self):
        other = self.register(OTHER_OWNER, "Bora")
        callbacks.add(client_id=other, redirect_uri="https://bora.example/geri")
        before = self.client(other)
        self.site.sign_in(OWNER)
        team.invite(client_id=self.client_id, email=DEV)
        self.site.sign_in(DEV)
        team.accept(client_id=self.client_id)
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.assertEqual(self.client()["redirectUris"], [FIRST])
        with self.assertRaises(self.site.PermissionError):
            callbacks.add(client_id=other, redirect_uri=SECOND)
        self.assertEqual(self.client(other), before)
        self.assertEqual(self.saved(other), ["https://bora.example/geri"])

    def test_only_the_addresses_of_an_existing_client_change(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        client = self.site.keycloak["test"].clients[self.client()["id"]]
        client["description"] = "elle yazıldı"
        client["webOrigins"] = ["https://portal.ada.example"]
        before = self.client()
        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(self.client(), {**before, "redirectUris": sorted([FIRST, SECOND])})

    def test_a_failed_push_saves_nothing_and_can_be_repeated(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        for method in ("find_clients", "update_client"):
            for error in (TimeoutError("t"), RuntimeError("r"), http.client.BadStatusLine("x")):
                with self.subTest(method=method, error=error):
                    repair = self.break_keycloak(method, error)
                    with self.assertRaises(self.site.ValidationError) as caught:
                        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
                    repair()
                    self.assertEqual(caught.exception.http_status_code, 503)
                    self.assertEqual(self.saved(), [FIRST])
        self.assertEqual(callbacks.add(client_id=self.client_id, redirect_uri=SECOND)["status"], "added")
        self.assertEqual(self.client()["redirectUris"], sorted([FIRST, SECOND]))

    def test_an_update_whose_answer_was_lost_can_be_repeated(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        keycloak = self.site.keycloak["test"]
        original = keycloak.update_client

        def lost(*args):
            original(*args)
            raise TimeoutError

        keycloak.update_client = lost
        with self.assertRaises(self.site.ValidationError):
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        keycloak.update_client = original
        self.assertEqual(callbacks.add(client_id=self.client_id, redirect_uri=SECOND)["status"], "added")
        self.assertEqual(self.client()["redirectUris"], sorted([FIRST, SECOND]))

    def test_an_address_saved_before_this_change_is_repaired_by_adding_it_again(self):
        self.site.tables["Idpass Redirect URI"].append(
            {"name": "eski", "application": self.row()["name"], "redirect_uri": FIRST}
        )
        self.assertEqual(callbacks.add(client_id=self.client_id, redirect_uri=FIRST)["status"], "exists")
        self.assertEqual(self.client()["redirectUris"], [FIRST])

    def test_two_people_adding_at_the_same_time_lose_no_address(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        third = "https://portal.ada.example/ucuncu"
        self.on_keycloak("update_client", lambda: callbacks.add(client_id=self.client_id, redirect_uri=third))
        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(sorted(self.saved()), sorted([FIRST, SECOND, third]))
        self.assertEqual(self.client()["redirectUris"], sorted([FIRST, SECOND, third]))

    def test_no_record_lock_is_held_while_keycloak_answers(self):
        held = []
        locks = {"open": False}
        db = self.site.db
        read, commit, rollback = db.get_value, db.commit, db.rollback

        def get_value(*args, for_update=False, **kwargs):
            locks["open"] = locks["open"] or for_update
            return read(*args, for_update=for_update, **kwargs)

        def end(action):
            def run():
                locks["open"] = False
                action()
            return run

        db.get_value, db.commit, db.rollback = get_value, end(commit), end(rollback)
        for method in ("find_clients", "create_client", "update_client"):
            keycloak = self.site.keycloak["test"]
            original = getattr(keycloak, method)
            setattr(keycloak, method, lambda *a, _o=original: (held.append(locks["open"]), _o(*a))[1])
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertTrue(held)
        self.assertNotIn(True, held)

    def test_a_closed_application_stays_closed(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.on_keycloak("update_client", self.close)
        names = []
        for _ in range(2):
            with self.assertRaises(self.site.ValidationError) as caught:
                callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
            names.append(type(caught.exception).__name__)
        # The interrupted request says "try again". The repeated one knows the reason.
        self.assertEqual(names, ["ServiceUnavailable", "ApplicationClosed"])
        self.assertIs(self.client()["enabled"], False)
        self.assertEqual(self.saved(), [FIRST])

    def test_closing_while_the_client_is_being_created_leaves_no_open_client(self):
        self.on_keycloak("create_client", self.close)
        with self.assertRaises(self.site.ValidationError):
            callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.assertIs(self.client()["enabled"], False)
        self.assertEqual(self.saved(), [])

    def test_a_client_closed_or_replaced_at_the_sign_in_service_is_not_touched(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        client = self.site.keycloak["test"].clients[self.client()["id"]]
        client["enabled"] = False
        before = self.client()
        with self.assertRaises(self.site.ValidationError):
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(self.client(), before)
        client["enabled"] = True
        self.row()["keycloak_id"] = "kc-baska"
        with self.assertRaises(self.site.ValidationError):
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(self.client()["redirectUris"], [FIRST])
        self.assertEqual(self.saved(), [FIRST])

    def test_a_right_that_ended_while_keycloak_answered_saves_nothing(self):
        self.site.sign_in(OWNER)
        team.invite(client_id=self.client_id, email=DEV)
        self.site.sign_in(DEV)
        team.accept(client_id=self.client_id)

        def end_right():
            self.site.tables["Idpass Application Developer"].clear()
            self.site.db.commit()

        self.on_keycloak("create_client", end_right)
        with self.assertRaises(self.site.PermissionError):
            callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.assertEqual(self.saved(), [])
        self.assertIs(self.client()["enabled"], False)
        # The next person with the right can still add an address.
        self.site.sign_in(OWNER)
        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual((self.client()["enabled"], self.client()["redirectUris"]), (True, [SECOND]))

    def test_an_address_that_was_refused_in_the_end_leaves_the_sign_in_service(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        before = self.client()
        team.invite(client_id=self.client_id, email=DEV)
        self.site.sign_in(DEV)
        team.accept(client_id=self.client_id)

        def end_right():
            self.site.tables["Idpass Application Developer"].clear()
            self.site.db.commit()

        self.on_keycloak("update_client", end_right)
        with self.assertRaises(self.site.PermissionError):
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual((self.client(), self.saved()), (before, [FIRST]))

    def test_an_address_change_waits_for_its_turn_and_then_gives_up(self):
        self.site.turns.add(self.client_id)
        with self.assertRaises(self.site.ValidationError) as caught:
            callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.assertEqual(caught.exception.http_status_code, 503)
        self.assertEqual((self.saved(), self.client()), ([], None))

    def test_the_settings_page_opens_the_live_client_with_its_addresses(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        repair = self.break_keycloak("create_client", TimeoutError("t"), "live")
        with self.assertRaises(self.site.ValidationError) as caught:
            applications.set_environment(client_id=self.client_id, environment="live", redirect_uri=SECOND)
        repair()
        self.assertEqual(caught.exception.http_status_code, 503)
        self.assertEqual((self.row()["environment"], self.saved()), ("test", [FIRST]))
        self.assertEqual(self.row()["keycloak_id"], self.client()["id"])

        applications.set_environment(client_id=self.client_id, environment="live", redirect_uri=SECOND)
        live = self.client(environment="live")
        self.assertEqual(live["redirectUris"], sorted([FIRST, SECOND]))
        self.assertEqual((self.row()["environment"], self.row()["keycloak_id"]), ("live", live["id"]))

    def test_saving_settings_without_an_address_needs_no_keycloak(self):
        repair = self.break_keycloak("find_clients", TimeoutError("t"))
        applications.set_environment(client_id=self.client_id, environment="test")
        repair()
        self.assertIsNone(self.client())

    def test_the_address_limit_has_its_own_name(self):
        name = self.row()["name"]
        self.site.tables["Idpass Redirect URI"].extend(
            {"name": f"a{i}", "application": name, "redirect_uri": f"{FIRST}/{i}"} for i in range(50)
        )
        with self.assertRaises(self.site.ValidationError) as caught:
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(type(caught.exception).__name__, "AddressLimit")
        self.assertFalse(hasattr(caught.exception, "http_status_code"))


if __name__ == "__main__":
    unittest.main()
