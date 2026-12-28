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

from control.idpass_cloud import applications, callbacks, client_sync, organizations, team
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

    def test_no_other_change_reaches_the_client_while_an_address_is_added(self):
        """Adding, settings, sync and closing wait for the turn, also right before the last step."""
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        third = "https://portal.ada.example/ucuncu"
        others = {
            "add": lambda: callbacks.add(client_id=self.client_id, redirect_uri=third),
            "settings": lambda: applications.set_environment(
                client_id=self.client_id, environment="live", redirect_uri=third
            ),
            "sync": lambda: client_sync.sync(client_id=self.client_id),
            "close": lambda: applications.disable(client_id=self.client_id),
        }
        keycloak = self.site.keycloak["test"]
        original = keycloak.find_clients
        for index, (name, other) in enumerate(others.items()):
            refused = []

            def find(client_id, _other=other, _refused=refused):
                found = original(client_id)  # The other request comes after Keycloak has answered.
                keycloak.find_clients = original
                try:
                    _other()
                    _refused.append(False)
                except self.site.ValidationError:
                    _refused.append(True)
                finally:
                    keycloak.find_clients = find
                return found

            address = f"{SECOND}/{index}"
            keycloak.find_clients = find
            with self.subTest(name):
                callbacks.add(client_id=self.client_id, redirect_uri=address)
                keycloak.find_clients = original
                self.assertTrue(refused and all(refused))
                self.assertIn(address, self.saved())
                self.assertEqual(self.client()["redirectUris"], sorted(self.saved()))
                self.assertIs(self.client()["enabled"], True)
            keycloak.find_clients = original
        self.assertNotIn(third, self.saved())
        self.assertEqual(self.site.turns, set())  # Every turn was given back.
        callbacks.add(client_id=self.client_id, redirect_uri=third)

    def test_every_failure_after_the_push_takes_the_address_back(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        before = self.client()
        store = client_sync.FrappeSyncStore
        real = {name: getattr(store, name) for name in ("mark_synced", "commit", "read_locked")}
        keycloak = self.site.keycloak["test"]
        update = keycloak.update_client

        def fail_once_after_push(name):
            state = {"failed": False}

            def wrapped(*args):
                if not state["failed"] and self.client()["redirectUris"] != [FIRST]:
                    state["failed"] = True
                    raise RuntimeError(name)
                return real[name](*args)

            return wrapped

        for name in real:
            with self.subTest(name):
                setattr(store, name, fail_once_after_push(name))
                try:
                    with self.assertRaises(self.site.ValidationError) as caught:
                        callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
                finally:
                    setattr(store, name, real[name])
                self.assertEqual(caught.exception.http_status_code, 503)
                self.assertEqual((self.client(), self.saved()), (before, [FIRST]))
        with self.subTest("lost answer"):
            state = {"lost": False}

            def lost(*args):
                update(*args)
                if not state["lost"]:
                    state["lost"] = True
                    raise TimeoutError

            keycloak.update_client = lost
            with self.assertRaises(self.site.ValidationError):
                callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
            keycloak.update_client = update
            self.assertEqual((self.client(), self.saved()), (before, [FIRST]))

    def test_an_interrupted_first_save_can_still_be_closed(self):
        keycloak = self.site.keycloak["test"]
        create = keycloak.create_client

        def lost(*args):
            create(*args)
            raise TimeoutError

        keycloak.create_client = lost
        with self.assertRaises(self.site.ValidationError):
            callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        keycloak.create_client = create
        self.assertEqual((self.client()["redirectUris"], self.row().get("keycloak_id")), ([], None))
        self.close()
        self.assertIs(self.client()["enabled"], False)

    def test_closing_a_live_application_closes_its_test_client(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        applications.set_environment(client_id=self.client_id, environment="live", redirect_uri=SECOND)
        self.close()
        for environment in ("test", "live"):
            self.assertIs(self.client(environment=environment)["enabled"], False)

    def test_a_live_application_closes_while_the_test_realm_is_away(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        applications.set_environment(client_id=self.client_id, environment="live", redirect_uri=SECOND)
        repair = self.break_keycloak("find_clients", TimeoutError("t"), "test")
        with self.assertLogs("idpass_cloud", "ERROR") as logged, self.assertRaises(self.site.ValidationError) as caught:
            applications.disable(client_id=self.client_id)
        self.site.db.rollback()  # Frappe does this after an error. The closing must survive it.
        repair()
        self.assertEqual(caught.exception.http_status_code, 503)
        self.assertIn("canlı ortamda kapandı", str(caught.exception))
        self.assertIn(self.client_id, "".join(logged.output))
        self.assertIs(self.client(environment="live")["enabled"], False)
        self.assertTrue(self.row()["disabled"])
        self.assertIs(self.client()["enabled"], True)
        self.close()  # The same request again closes the rest.
        self.assertIs(self.client()["enabled"], False)

    def test_a_late_sync_update_does_not_open_a_closed_application(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        keycloak = self.site.keycloak["test"]
        keycloak.update_client(self.client()["id"], {"clientId": self.client_id, "name": "Eski ad"})
        update, late = keycloak.update_client, []

        def time_out(*args):
            late.append(args)
            raise TimeoutError("t")

        keycloak.update_client = time_out
        with self.assertRaises(self.site.ValidationError):
            client_sync.sync(client_id=self.client_id)
        keycloak.update_client = update
        self.close()
        self.assertEqual(len(late), 1)
        update(*late[0])
        self.assertIs(self.client()["enabled"], False)

    def test_sync_does_not_open_a_client_after_a_closing_that_was_cut_off(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        keycloak = self.site.keycloak["test"]
        update = keycloak.update_client

        def lose_answer(*args):
            update(*args)
            raise TimeoutError("t")

        keycloak.update_client = lose_answer
        with self.assertRaises(self.site.ValidationError):
            applications.disable(client_id=self.client_id)
        keycloak.update_client = update
        self.assertFalse(self.row().get("disabled"))
        with self.assertRaises(self.site.ValidationError) as caught:
            client_sync.sync(client_id=self.client_id)
        self.assertIn("Kapatma işlemini yeniden yapın", str(caught.exception))
        self.assertIs(self.client()["enabled"], False)
        self.close()

    def test_a_client_that_sync_creates_late_is_of_no_use(self):
        # A record from before this change: it has an address but no client.
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        keycloak = self.site.keycloak["test"]
        keycloak.clients.clear()
        self.row()["keycloak_id"] = None
        create, late = keycloak.create_client, []

        def time_out(representation):
            late.append(representation)
            raise TimeoutError("t")

        keycloak.create_client = time_out
        with self.assertRaises(self.site.ValidationError):
            client_sync.sync(client_id=self.client_id)
        create(late[0])
        self.assertEqual(self.client()["redirectUris"], [])
        self.close()  # The late client can still be closed.
        self.assertIs(self.client()["enabled"], False)

    def test_sync_links_a_new_client_before_it_gets_its_addresses(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        keycloak = self.site.keycloak["test"]
        keycloak.clients.clear()
        self.row()["keycloak_id"] = None
        linked = []
        self.on_keycloak("update_client", lambda: linked.append(self.row()["keycloak_id"]))
        self.assertEqual(client_sync.sync(client_id=self.client_id)["status"], "created")
        self.assertEqual(linked, [self.client()["id"]])
        self.assertEqual(self.client()["redirectUris"], [FIRST])

    def test_a_database_that_stays_away_is_logged_and_answers_503(self):
        class Lost(Exception):
            """The driver's own error."""

        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        db = self.site.db
        db.OperationalError = Lost
        keycloak = self.site.keycloak["test"]
        update = keycloak.update_client

        def away(*_args, **_kwargs):
            raise Lost("server has gone away")

        def stop_after(*args):
            update(*args)
            db.get_value = db.rollback = db.sql = db.connect = db.commit = away
            db.close = lambda: None

        for name, call in {
            "add": lambda: callbacks.add(client_id=self.client_id, redirect_uri=SECOND),
            "close": lambda: applications.disable(client_id=self.client_id),
        }.items():
            before = dict(vars(db))
            keycloak.update_client = stop_after
            with self.subTest(name), self.assertLogs("idpass_cloud", "ERROR") as logged:
                with self.assertRaises(self.site.ValidationError) as caught:
                    call()
                self.assertEqual(caught.exception.http_status_code, 503)
                self.assertIn(self.client_id, "".join(logged.output))
            vars(db).clear()
            vars(db).update(before)
            keycloak.update_client = update
            db.rollback()
            self.site.turns.clear()  # The database drops the named lock with the connection.
        self.assertFalse(self.row().get("disabled"))
        self.close()

    def test_a_lost_turn_stops_the_request_before_keycloak(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        before = self.client()
        real = client_sync.FrappeSyncStore.release
        calls = {
            "add": lambda: callbacks.add(client_id=self.client_id, redirect_uri=SECOND),
            "close": lambda: applications.disable(client_id=self.client_id),
            "sync": lambda: client_sync.sync(client_id=self.client_id),
        }
        for name, call in calls.items():
            client_sync.FrappeSyncStore.release = lambda store: (real(store), False)[1]
            try:
                with self.subTest(name), self.assertRaises(self.site.ValidationError):
                    call()
            finally:
                client_sync.FrappeSyncStore.release = real
            self.assertEqual((self.client(), self.saved()), (before, [FIRST]))

    def test_a_test_application_closes_while_the_live_realm_is_away(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.break_keycloak("find_clients", TimeoutError("t"), "live")
        self.close()
        self.assertIs(self.client()["enabled"], False)

    def test_a_stranger_does_not_wait_for_the_turn(self):
        self.site.sign_in(OTHER_OWNER)
        asked = []
        sql = self.site.db.sql
        self.site.db.sql = lambda *args: (asked.append(args), sql(*args))[1]
        for call in (
            lambda: callbacks.add(client_id=self.client_id, redirect_uri=FIRST),
            lambda: applications.set_environment(client_id=self.client_id, environment="test"),
            lambda: applications.disable(client_id=self.client_id),
            lambda: client_sync.sync(client_id=self.client_id),
        ):
            with self.assertRaises(self.site.PermissionError):
                call()
        self.assertEqual(asked, [])

    def test_a_lost_database_connection_takes_the_address_back(self):
        class Lost(Exception):
            """The driver's own error. Frappe does not translate it."""

        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        before = self.client()
        db = self.site.db
        db.OperationalError = Lost
        read, rollback = db.get_value, db.rollback
        state = {"open": True}

        def guarded(action):
            def run(*args, **kwargs):
                if not state["open"]:
                    raise Lost("server has gone away")
                return action(*args, **kwargs)

            return run

        def connect():
            rollback()  # The database undoes the open transaction and drops the named lock.
            self.site.turns.clear()
            state["open"] = True

        db.get_value, db.rollback = guarded(read), guarded(rollback)
        db.close, db.connect = (lambda: None), connect
        keycloak = self.site.keycloak["test"]
        update = keycloak.update_client

        def cut_after(*args):
            update(*args)
            keycloak.update_client = update
            state["open"] = False

        keycloak.update_client = cut_after
        with self.assertRaises(self.site.ValidationError) as caught:
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(caught.exception.http_status_code, 503)
        self.assertEqual((self.client(), self.saved()), (before, [FIRST]))
        self.assertEqual(callbacks.add(client_id=self.client_id, redirect_uri=SECOND)["status"], "added")

    def test_no_keycloak_call_starts_after_the_time_is_up(self):
        opened = []
        admin = client_sync.KeycloakClientAdmin(
            "http://localhost", "r", "a", "s", until=client_sync.time.monotonic() - 1,
            opener=type("Opener", (), {"open": lambda *a, **k: opened.append(a)})(),
        )
        with self.assertRaises(TimeoutError):
            admin.find_clients(self.client_id)
        self.assertEqual(opened, [])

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
        client_sync.sync(client_id=self.client_id)
        applications.disable(client_id=self.client_id)
        self.assertTrue(held)
        self.assertNotIn(True, held)

    def test_a_closed_application_stays_closed(self):
        callbacks.add(client_id=self.client_id, redirect_uri=FIRST)
        self.close()
        with self.assertRaises(self.site.ValidationError) as caught:
            callbacks.add(client_id=self.client_id, redirect_uri=SECOND)
        self.assertEqual(type(caught.exception).__name__, "ApplicationClosed")
        with self.assertRaises(self.site.ValidationError):
            client_sync.sync(client_id=self.client_id)
        self.assertIs(self.client()["enabled"], False)
        self.assertEqual(self.saved(), [FIRST])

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
        self.assertEqual(self.client()["redirectUris"], [])  # Nobody can sign in without an address.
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
