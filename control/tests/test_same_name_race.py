"""Two requests at the same time never save the same application or organization twice.

The in-memory site keeps the rule of the real database: plain reads of one request show the data
from its first read, until a commit. A locking read shows the newest data. The other request saves
while this one waits for the lock. All data is made up (.example).
"""

from __future__ import annotations

import pathlib
import sys
import unittest
import unittest.mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud import applications, invitation_mail, locks, organizations, team
from control.tests.test_id_p272 import OWNER_ADA, IsolatedFrappeSite, patched_frappe


class LockOrderTest(unittest.TestCase):
    def test_the_commit_comes_before_the_lock(self):
        # A commit lets go of the locks, so the other order would lock nothing.
        calls = []
        db = SimpleNamespace(
            commit=lambda: calls.append("commit"),
            get_value=lambda *_args, for_update=False: calls.append("lock" if for_update else "read"),
        )
        locks.lock_and_refresh(SimpleNamespace(db=db), "Idpass Organization", "ORG-1")
        self.assertEqual(calls, ["read", "commit", "lock"])


class SameNameRaceTest(unittest.TestCase):
    def setUp(self):
        self.site = IsolatedFrappeSite()
        self.site.add_user(OWNER_ADA, subject="kc-sub-yaris-1")
        patched = patched_frappe(self.site)
        patched.__enter__()
        self.addCleanup(patched.__exit__, None, None, None)
        self.site.sign_in(OWNER_ADA)

    def save_during_the_wait(self, locked_doctype, save):
        """Run save() as the other request when this one asks for the lock."""
        site, find, commit = self.site, self.site._find, self.site.db.commit
        state = {"first_read": False, "unseen": [], "saved": False}

        def plain_find(doctype, filters):
            state["first_read"] = True
            return [row for row in find(doctype, filters) if not any(row is new for new in state["unseen"])]

        def get_value(doctype, filters, fields="name", as_dict=False, for_update=False):
            if not for_update:
                return IsolatedFrappeSite._get_value(site, doctype, filters, fields, as_dict)
            site._find = find
            try:
                if doctype == locked_doctype and not state["saved"]:
                    state["saved"] = True
                    waited_with_old_data = state["first_read"]
                    before = {name: list(rows) for name, rows in site.tables.items()}
                    save()
                    state["first_read"] = waited_with_old_data
                    state["unseen"] = [
                        row for name, rows in site.tables.items() for row in rows
                        if waited_with_old_data and not any(row is old for old in before[name])
                    ]
                return IsolatedFrappeSite._get_value(site, doctype, filters, fields, as_dict)
            finally:
                site._find = plain_find

        def end_the_picture():
            state.update(first_read=False, unseen=[])
            commit()

        site._find, site.db.get_value, site.db.commit = plain_find, get_value, end_the_picture

    def test_the_second_request_does_not_add_the_same_application_again(self):
        organization = organizations.create_organization(organization_name="Ada")["name"]
        request = {"organization": organization, "application_name": "Portal", "environment": "test"}
        self.save_during_the_wait("Idpass Organization", lambda: applications.register(**request))
        self.site.db.get_value("User", OWNER_ADA)  # The sign-in check reads before the endpoint runs.
        with self.assertRaises(self.site.DuplicateEntryError):
            applications.register(**request)
        self.assertEqual(len(self.site.tables["Idpass Application"]), 1)

    def test_the_second_request_does_not_invite_the_same_person_again(self):
        organization = organizations.create_organization(organization_name="Ada")["name"]
        app = applications.register(organization=organization, application_name="Portal", environment="test")
        request = {"client_id": app["client_id"], "email": "yeni@deneme.example"}
        self.save_during_the_wait("Idpass Application", lambda: team.invite(**request))
        self.assertEqual(team.invite(**request)["status"], "Invited")
        self.assertEqual(len(self.site.tables["Idpass Application Developer"]), 1)

    def test_two_requests_do_not_pass_the_daily_mail_limits_together(self):
        organization = organizations.create_organization(organization_name="Ada")["name"]
        first, second = (
            applications.register(organization=organization, application_name=name, environment="test")
            for name in ("Portal", "Mobil")
        )
        mails = self.site.tables["Email Queue"]
        # One organization lock would not do: the person limit counts the mails of every sender.
        for limit, email in (("DAILY_LIMIT", "iki"), ("DAILY_LIMIT_PER_PERSON", "bir")):
            with self.subTest(limit=limit), unittest.mock.patch.object(invitation_mail, limit, len(mails) + 1):
                before = len(mails)
                other = {"client_id": first["client_id"], "email": "bir@deneme.example"}
                self.save_during_the_wait("DocType", lambda: team.invite(**other))
                self.site.db.get_value("User", OWNER_ADA)
                with self.assertRaises(self.site.RateLimitExceededError):
                    team.invite(client_id=second["client_id"], email=f"{email}@deneme.example")
                self.assertEqual(len(mails), before + 1)
                del mails[:]
                del self.site.tables["Idpass Application Developer"][:]

    def test_an_invitation_keeps_its_lock_until_the_mail_is_queued(self):
        organization = organizations.create_organization(organization_name="Ada")["name"]
        app = applications.register(organization=organization, application_name="Portal", environment="test")
        site, calls = self.site, []
        get_value, commit, sendmail = site.db.get_value, site.db.commit, site.sendmail

        def read(doctype, *args, for_update=False, **options):
            if for_update:
                calls.append(doctype)
            return get_value(doctype, *args, for_update=for_update, **options)

        site.db.get_value = read
        site.db.commit = lambda: (calls.append("commit"), commit())
        site.sendmail = lambda **message: (calls.append("mail"), sendmail(**message))[1]
        team.invite(client_id=app["client_id"], email="yeni@deneme.example")
        # A commit in between would let the next request count before this mail is there.
        self.assertEqual(calls, ["commit", "DocType", "Idpass Application", "mail"])

    def test_the_second_request_gets_the_same_organization(self):
        first = []
        self.save_during_the_wait(
            "User", lambda: first.append(organizations.create_organization(organization_name="Ada"))
        )
        second = organizations.create_organization(organization_name="Ada")
        self.assertEqual((second["name"], second["created"]), (first[0]["name"], False))
        self.assertEqual(len(self.site.tables["Idpass Organization"]), 1)


if __name__ == "__main__":
    unittest.main()
