"""Run from bench/sites with IDPASS_INVITATION_SITE set to a disposable site.

The test saves its records for good and sends nothing: the messages stay in the queue of the site.
"""

import email
import email.policy
import os
import re
import threading
import unittest

SITE = os.environ.get("IDPASS_INVITATION_SITE")
OWNER = "sahip@davet.example"
PARALLEL = 4


@unittest.skipUnless(SITE, "IDPASS_INVITATION_SITE is not set")
class InvitationMailSiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import frappe
        from idpass_cloud import applications, organizations

        cls.connect()
        cls.addClassCleanup(frappe.destroy)
        frappe.flags.in_test = True  # A new mail account is not tried out at a mail server.
        frappe.flags.mute_emails = True
        if not frappe.db.exists("Email Account", {"default_outgoing": 1}):
            frappe.get_doc({
                "doctype": "Email Account", "email_account_name": "davet", "email_id": "idpass@davet.example",
                "enable_outgoing": 1, "default_outgoing": 1, "smtp_server": "smtp.davet.example",
                "awaiting_password": 1,
            }).insert()
        if not frappe.db.exists("User", OWNER):
            frappe.get_doc({
                "doctype": "User", "email": OWNER, "first_name": "Ada", "send_welcome_email": 0,
                "user_type": "Website User",
                "social_logins": [{"provider": "keycloak", "userid": "kc-sub-davet"}],
            }).insert()
        frappe.flags.in_test = frappe.flags.mute_emails = False
        frappe.set_user(OWNER)
        organization = organizations.create_organization(organization_name="Ada Yazılım")["name"]
        cls.client_ids = [
            applications.register(
                organization=organization, application_name=f"Portal {frappe.generate_hash(length=8)}", environment="test"
            )["client_id"]
            for _ in range(PARALLEL)
        ]
        frappe.db.commit()

    @staticmethod
    def connect():
        import frappe

        frappe.init(site=SITE, sites_path=os.getcwd())
        frappe.connect()
        frappe.conf.host_name = "https://hesap.example"
        if frappe.db.exists("User", OWNER):
            frappe.set_user(OWNER)

    def invite_together(self, limit, address):
        import frappe
        from unittest import mock
        from idpass_cloud import invitation_mail, team

        start, answers = threading.Barrier(PARALLEL), []

        def request(number):
            self.connect()
            try:
                frappe.db.get_value("User", OWNER)  # The sign-in check reads before the endpoint runs.
                start.wait(30)
                team.invite(client_id=self.client_ids[number], email=address(number))
                frappe.db.commit()
                answers.append("sent")
            except Exception as error:
                frappe.db.rollback()
                answers.append(type(error).__name__)
            finally:
                frappe.destroy()

        with mock.patch.object(invitation_mail, *limit):
            threads = [threading.Thread(target=request, args=(number,)) for number in range(PARALLEL)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
        return sorted(answers)

    def test_parallel_requests_do_not_pass_a_limit_together(self):
        import frappe

        refused = ["RateLimitExceededError"] * (PARALLEL - 1) + ["sent"]
        tag = frappe.generate_hash(length=8)
        self.assertEqual(
            self.invite_together(("DAILY_LIMIT_PER_PERSON", 1), lambda _number: f"bir-{tag}@davet.example"), refused
        )
        frappe.db.rollback()  # See what the threads have saved.
        # The same messages that invitation_mail counts, also on a site that was used on an earlier day.
        day = frappe.utils.add_days(frappe.utils.now_datetime(), -1)
        sent = frappe.db.count(
            "Email Queue",
            {"owner": OWNER, "reference_doctype": "Idpass Application Developer", "creation": [">", day]},
        )
        self.assertEqual(
            self.invite_together(("DAILY_LIMIT", sent + 1), lambda number: f"kisi{number}-{tag}@davet.example"), refused
        )

    def test_the_finished_message_carries_its_logo(self):
        import frappe
        from idpass_cloud import team

        person = f"ham-{frappe.generate_hash(length=8)}@davet.example"
        self.assertTrue(team.invite(client_id=self.client_ids[0], email=person)["email_queued"])
        name = frappe.get_all("Email Queue Recipient", {"recipient": person}, pluck="parent")[0]
        raw = frappe.db.get_value("Email Queue", name, "message")
        if path := os.environ.get("IDPASS_INVITATION_EML"):
            with open(path, "w", encoding="utf-8") as file:
                file.write(raw)
        message = email.message_from_string(raw, policy=email.policy.default)
        (related,) = [part for part in message.walk() if part.get_content_type() == "multipart/related"]
        html, logo = related.iter_parts()
        self.assertEqual((logo.get_content_type(), logo.get_content_disposition()), ("image/png", "inline"))
        content = html.get_content()
        # The only picture is the one inside the message.
        self.assertEqual(re.findall(r'(?i)\ssrc\s*=\s*"([^"]*)"', content), ["cid:" + logo["Content-ID"].strip("<>")])
        self.assertNotRegex(content, r"(?i)<svg|data:image|url\(|\sembed=")
        for body in (content, message.get_body(("plain",)).get_content()):
            self.assertIn("https://hesap.example/invitations", body)


if __name__ == "__main__":
    unittest.main()
