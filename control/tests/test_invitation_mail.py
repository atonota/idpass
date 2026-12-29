"""The invited person gets one e-mail with the address of the page /invitations.

Frappe is not installed here. The isolated in-memory site from test_id_p272 plays Frappe and keeps
its outgoing mail in a table, so nothing is sent. All data is made up (.example).
"""

from __future__ import annotations

import datetime
import pathlib
import re
import struct
import sys
import unittest
import unittest.mock

import jinja2

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.idpass_cloud import applications, invitation_mail, invitation_texts, organizations, team
from control.tests.test_id_p272 import (
    OWNER_ADA,
    OWNER_BORA,
    SYSTEM_ADMIN,
    IsolatedFrappeSite,
    patched_frappe,
)

APP = ROOT / "control" / "idpass_cloud"
DEV = "gelistirici@ada.example"
PAGE = "https://hesap.example/invitations"
DEVELOPER = "Idpass Application Developer"


def render(message, kind):
    # Frappe does not autoescape e-mail templates. The template must escape.
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(APP)), autoescape=False, undefined=jinja2.StrictUndefined
    )
    text = env.get_template(f"templates/emails/{message['template']}.{kind}").render(**message["args"])
    if kind == "txt":
        return text
    # Frappe puts the finished text into the frame as a value.
    frame = env.get_template(message["wrapper"])
    return frame.render(title=message["subject"], content=text)


class InvitationMailTest(unittest.TestCase):
    def setUp(self):
        self.site = IsolatedFrappeSite()
        for index, user in enumerate((OWNER_ADA, OWNER_BORA, DEV)):
            self.site.add_user(user, subject=f"kc-sub-posta-{index}")
        self.site.add_user(SYSTEM_ADMIN, subject="kc-sub-posta-sys", roles=("System Manager",))
        patched = patched_frappe(self.site)
        patched.__enter__()
        self.addCleanup(patched.__exit__, None, None, None)
        self.client_id = self.application()

    def application(self, name="Portal", company="Ada Yazılım"):
        self.site.sign_in(OWNER_ADA)
        rows = self.site.tables["Idpass Organization"]
        organization = (
            rows[0]["name"] if rows else organizations.create_organization(organization_name=company)["name"]
        )
        return applications.register(organization=organization, application_name=name)["client_id"]

    def invite(self, email=DEV, client_id=None, owner=OWNER_ADA):
        self.site.sign_in(owner)
        return team.invite(client_id=client_id or self.client_id, email=email)

    def later(self, **time):
        self.site.now += datetime.timedelta(**time)

    @property
    def mails(self):
        return self.site.tables["Email Queue"]

    def test_the_invited_person_gets_the_page_address(self):
        self.assertEqual(self.invite("  Gelistirici@ADA.example ")["status"], "Invited")
        (message,) = self.mails
        self.assertEqual(message["recipients"], [DEV])
        self.assertEqual(message["reference_doctype"], DEVELOPER)
        self.assertEqual(message["reference_name"], self.site.tables[DEVELOPER][0]["name"])
        # Another person's names must not decide what stands in the subject line.
        self.assertNotIn("Portal", message["subject"])
        for kind in ("html", "txt"):
            with self.subTest(kind=kind):
                text = render(message, kind)
                for part in (PAGE, "Portal", "Ada Yazılım", DEV):
                    self.assertIn(part, text)
                for secret in (self.client_id, OWNER_ADA):
                    self.assertNotIn(secret, text)

    def test_the_mail_speaks_turkish_first_and_then_english(self):
        self.invite()
        (message,) = self.mails
        self.assertEqual(message["subject"], "Uygulama daveti (App invitation)")
        html, text = render(message, "html"), render(message, "txt")
        for body in (html, text):
            order = [
                body.index(part)
                for part in (
                    "English text is below.",
                    "Bir uygulama için davet edildiniz",
                    PAGE + "?_lang=tr",
                    "size yetki verilmez",
                    "You are invited to an app",
                    PAGE + "?_lang=en",
                    "You get no rights until you accept",
                )
            ]
            self.assertEqual(order, sorted(order))
        self.assertRegex(html, r'<p lang="en"[^>]*>English text is below\.</p>')
        english = html[html.index('<div lang="en"'):html.index("</div>")]
        self.assertIn(">Open the invitation</a>", english)
        self.assertNotRegex(english.replace("Ada Yazılım", ""), r"[çğıöşüÇĞİÖŞÜ]")
        # The address to copy stands there once, with an explanation in each language.
        self.assertEqual(html.count(f">{PAGE}</a>"), 1)
        self.assertIn("If the button does not work", html)
        self.assertIn("Düğme çalışmazsa", html)
        self.assertIn("idpass sent this email.", html)

    def test_the_mail_names_the_buttons_of_the_page(self):
        self.invite()
        for lang in ("tr", "en"):
            button = "“" + invitation_texts.TEXTS[lang]["accept_button"] + "”"
            for kind in ("html", "txt"):
                self.assertIn(button, render(self.mails[0], kind))

    def test_names_are_only_text_in_the_mail(self):
        client_id = self.application(name='<a href="/sahte">Portal</a>')
        self.invite(client_id=client_id)
        html = render(self.mails[0], "html")
        self.assertNotIn('<a href="/sahte">', html)
        self.assertIn("&lt;a href=", html)

    def test_a_name_never_runs_as_a_template(self):
        client_id = self.application(name="{{ 7 * 191 }}")
        self.invite(client_id=client_id)
        # With raw_html, Frappe runs the finished message as a template a second time.
        self.assertFalse(self.mails[0].get("raw_html"))
        for kind in ("html", "txt"):
            self.assertIn("{{ 7 * 191 }}", render(self.mails[0], kind))

    def test_nobody_but_the_owner_can_make_the_service_send(self):
        for user in (OWNER_BORA, DEV, SYSTEM_ADMIN, "Guest"):
            with self.subTest(user=user), self.assertRaises(self.site.PermissionError):
                self.invite("baskasi@ada.example", owner=user)
        with self.assertRaises(self.site.PermissionError):
            self.invite(client_id="idpass-" + "f" * 32)
        self.assertEqual(self.mails, [])

    def test_a_repeated_invitation_sends_again_only_after_a_while(self):
        self.invite()
        self.later(minutes=9)
        self.assertEqual(self.invite()["status"], "Invited")
        self.assertEqual(len(self.mails), 1)
        self.later(minutes=2)
        self.invite()
        self.assertEqual(len(self.mails), 2)
        self.assertEqual(len(self.site.tables[DEVELOPER]), 1)

    def test_a_mail_that_could_not_leave_is_replaced_at_once(self):
        self.invite()
        self.mails[0]["status"] = "Error"
        self.invite()
        self.assertEqual(len(self.mails), 2)

    def test_an_accepted_invitation_sends_nothing_more(self):
        self.invite()
        self.site.sign_in(DEV)
        team.accept(client_id=self.client_id)
        self.later(days=1)
        self.assertEqual(self.invite()["status"], "Accepted")
        self.assertEqual(len(self.mails), 1)

    def test_a_closed_application_invites_nobody(self):
        self.site.tables["Idpass Application"][0]["disabled"] = 1
        with self.assertRaisesRegex(self.site.ValidationError, "kapalı"):
            self.invite()
        self.assertEqual((self.mails, self.site.tables[DEVELOPER]), ([], []))

    def test_nothing_in_the_mail_loads_from_outside(self):
        # Only a link the person clicks may carry an address. "embed" names a picture sent inside the message.
        outside = re.compile(
            r"<(?!a\s)[^>]*[\s:]href\s*=|\s(?:src|srcset|poster|data|background|action)\s*="
            r"|url\(|image-set\(|@import|<(?:svg|link|script|iframe|embed|object)\b|<img(?!\s+embed=\"idpass-logo\.png\")|data:image",
            re.IGNORECASE,
        )
        for bad in (
            '<IMG SRC="https://a.example/x.png">',
            '<img embed="idpass-logo.png" src="https://a.example/x.png">',
            '<img embed="files/baska.png">',
            '<img alt="data:image/png;base64,AA">',
            '<svg><image href="https://a.example/x.png"/></svg>',
            '<svg><use xlink:href="https://a.example/x.svg#a"/></svg>',
            '<video poster="https://a.example/x.png">',
            "<style>@import 'x'</style>",
            '<p style="background:URL(x)">',
            '<p style="background:image-set(\'x\' 1x)">',
        ):
            self.assertRegex(bad, outside)
        self.assertNotRegex('<a style="color:red" href="https://a.example">', outside)
        self.invite()
        html = render(self.mails[-1], "html")
        self.assertNotRegex(html, outside)
        for path in (pathlib.Path(team.__file__).parent / "templates/emails").glob("*.html"):
            with self.subTest(template=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), outside)

    def test_the_logo_travels_inside_the_message(self):
        self.invite()
        (message,) = self.mails
        (logo,) = message["inline_images"]
        self.assertEqual(logo["filename"], "idpass-logo.png")
        self.assertEqual(logo["filecontent"][:8], b"\x89PNG\r\n\x1a\n")
        (tag,) = re.findall(r"<img [^>]*>", render(message, "html"))
        self.assertIn('embed="idpass-logo.png"', tag)
        # Without the picture the person reads the brand name. A screen reader hears it once.
        self.assertIn('alt="idpass"', tag)
        width, height = struct.unpack(">II", logo["filecontent"][16:24])
        self.assertIn(f'width="{width // 2}" height="{height // 2}"', tag)
        self.assertNotIn("logo", render(message, "txt"))

    def test_the_mail_leaves_without_a_logo_that_cannot_be_read(self):
        missing = unittest.mock.patch.object(invitation_mail, "LOGO", ROOT / "yok.png")
        with missing, self.assertLogs("idpass_cloud", "ERROR"):
            self.assertIs(self.invite()["email_queued"], True)
        html = render(self.mails[0], "html")
        # No picture tag stays behind, because mail programs draw a broken picture for it.
        self.assertNotIn("<img", html)
        self.assertRegex(html, r"<td [^>]*>\s*idpass\s*</td>")
        self.assertIn(PAGE, html)

    def test_a_name_cannot_put_a_file_of_the_server_in_the_mail(self):
        self.invite(client_id=self.application(name='embed="private/files/gizli"'))
        # The mail library looks for this mark in the finished message.
        marks = re.findall(r"""embed=["'](.*?)["']""", render(self.mails[0], "html"))
        self.assertEqual(marks, ["idpass-logo.png"])

    def no_account(self, **_message):
        raise self.site.OutgoingEmailError("no account")

    def test_without_a_mail_no_invitation_stays(self):
        self.site.sendmail = self.no_account
        with self.assertRaisesRegex(self.site.ValidationError, "e-postası gönderilemedi") as caught:
            self.invite()
        self.assertEqual(caught.exception.http_status_code, 503)
        # Frappe does this when a request ends with an error. A commit after the save would break it.
        self.site.db.rollback()
        self.assertEqual(self.site.tables[DEVELOPER], [])

    def test_a_failed_repeat_does_not_deny_the_earlier_invitation(self):
        self.invite()
        self.later(minutes=11)
        self.site.sendmail = self.no_account
        with self.assertRaises(self.site.ValidationError) as caught:
            self.invite()
        self.site.db.rollback()
        self.assertEqual(self.site.tables[DEVELOPER][0]["status"], "Invited")
        self.assertNotIn("kaydedilmedi", str(caught.exception))

    def test_a_person_who_refuses_mail_is_not_a_temporary_failure(self):
        self.site.sendmail = lambda **_message: []  # Frappe drops a person who refused its mail.
        with self.assertRaisesRegex(self.site.ValidationError, "başka bir e-posta adresini") as caught:
            self.invite()
        self.assertIs(type(caught.exception), self.site.ValidationError)

    def test_a_name_that_carries_a_web_address_is_not_in_the_mail(self):
        # Mail programs turn a bare address into a link, and the sender is genuine.
        for name in (
            "Hemen girin: https://sahte.example/giris",
            "sahte.example",
            "san.sahte.example",
            "WWW.sahte",
            "sahte。example",
            "Yazın: kisi@sahte.example",
        ):
            with self.subTest(name=name):
                self.invite(client_id=self.application(name=name))
                for kind in ("html", "txt"):
                    text = render(self.mails[-1], kind)
                    self.assertNotIn("sahte", text.lower())
                    self.assertIn("Ada Yazılım", text)
                    self.assertIn("sizi bir uygulama için davet etti", text)
                    self.assertIn("invited you to an app.", text)
                self.mails.clear()
        for name in ("Ada A.Ş. Portal", "Portal 2.0", "Dr. Ada"):
            with self.subTest(name=name):
                self.invite(client_id=self.application(name=name))
                self.assertIn(name, render(self.mails[-1], "txt"))
                self.mails.clear()
        # A space after the short form keeps the name readable, and no mail program makes a link of it.
        for name, shown in (
            ("Ada Yazılım Ltd.Şti.", "Ada Yazılım Ltd. Şti."),
            ("Ada San.Tic.Ltd.Şti.", "Ada San. Tic. Ltd. Şti."),
            ("ADA İNŞ.SAN.VE TİC.A.Ş.", "ADA İNŞ. SAN. VE TİC. A.Ş."),
            ("Ada ltd.com", "Ada ltd. com"),
        ):
            with self.subTest(name=name):
                self.invite(client_id=self.application(name=name))
                self.assertIn(shown, render(self.mails[-1], "txt"))
                self.mails.clear()

    def test_an_organization_name_with_a_web_address_is_left_out_in_both_languages(self):
        self.site.tables["Idpass Organization"][0]["organization_name"] = "www.sahte.example"
        self.invite()
        for kind in ("html", "txt"):
            text = render(self.mails[-1], kind)
            self.assertNotIn("sahte", text)
            self.assertIn("Bir kurum sizi", text)
            self.assertIn("An organization invited you", text)

    def test_one_person_does_not_get_mail_without_end(self):
        for number in range(invitation_mail.DAILY_LIMIT_PER_PERSON):
            self.invite(client_id=self.application(name=f"Portal {number}"))
        with self.assertRaises(self.site.RateLimitExceededError):
            self.invite()
        self.invite("baskasi@ada.example")
        # A mail that did not leave most likely never reached the person.
        for row in self.mails:
            row["status"] = "Error"
        self.invite()
        # Failed mails have their own limit, whoever sent them.
        self.mails[-1]["status"] = "Error"
        for row in self.mails:
            row["owner"] = OWNER_BORA
        tries = sum(row["recipients"] == [DEV] for row in self.mails)
        with unittest.mock.patch.object(invitation_mail, "DAILY_TRIES_PER_PERSON", tries):
            with self.assertRaises(self.site.RateLimitExceededError):
                self.invite()
        self.invite()

    def reason(self, **request):
        """The panel cannot show our text. It needs a fixed word for every refusal."""
        self.site.local.response.clear()
        with self.assertRaises(Exception):
            self.invite(**request)
        return self.site.local.response.get("idpass_error")

    def test_every_refusal_carries_its_reason(self):
        good = self.site.sendmail
        self.site.sendmail = self.no_account
        self.assertEqual(self.reason(), "invitation_mail_failed")
        self.site.sendmail = lambda **_message: []
        self.assertEqual(self.reason(), "invitation_mail_refused")
        self.site.sendmail = good
        with unittest.mock.patch.object(invitation_mail, "DAILY_LIMIT_PER_PERSON", 0):
            self.assertEqual(self.reason(email="yeni@ada.example"), "invitation_person_limit")
        with unittest.mock.patch.object(invitation_mail, "DAILY_LIMIT", 0):
            self.assertEqual(self.reason(email="yeni@ada.example"), "invitation_sender_limit")
        self.site.tables["Idpass Application"][0]["disabled"] = 1
        self.assertEqual(self.reason(), "application_disabled")

    def test_the_answer_says_if_a_new_mail_is_on_its_way(self):
        self.assertIs(self.invite()["email_queued"], True)
        self.assertIs(self.invite()["email_queued"], False)
        self.later(minutes=11)
        self.assertIs(self.invite()["email_queued"], True)
        self.site.tables[DEVELOPER][0]["status"] = "Accepted"
        self.assertIs(self.invite()["email_queued"], False)

    def test_the_list_shows_a_mail_that_did_not_leave(self):
        self.invite()

        def failed():
            self.site.sign_in(OWNER_ADA)
            return team.invitations(client_id=self.client_id)["invitations"][0]["email_failed"]

        self.assertIs(failed(), False)
        self.mails[-1]["status"] = "Error"
        self.assertIs(failed(), True)
        self.later(minutes=1)
        self.invite()  # The newer mail counts, in whatever order the rows come.
        self.mails.reverse()
        self.assertIs(failed(), False)
        self.mails.reverse()
        self.mails[-1]["status"] = "Error"
        self.site.tables[DEVELOPER][0]["status"] = "Accepted"
        self.assertIs(failed(), False)

    def test_the_address_never_comes_from_the_request(self):
        for host in (None, "http://hesap.example"):
            with self.subTest(host=host):
                self.site.conf.pop("host_name", None)
                if host:
                    self.site.conf["host_name"] = host
                with self.assertLogs("idpass_cloud", "WARNING") as logs:
                    with self.assertRaises(self.site.ValidationError):
                        self.invite()
                self.assertIn("host_name", "".join(logs.output))
                self.assertEqual(self.mails, [])

    def test_one_owner_cannot_send_without_end(self):
        for number in range(invitation_mail.DAILY_LIMIT):
            self.invite(f"kisi{number}@ada.example")
        with self.assertRaises(self.site.RateLimitExceededError):
            self.invite()
        self.later(days=1, minutes=1)
        self.assertEqual(self.invite()["status"], "Invited")
        self.assertEqual(len(self.mails), invitation_mail.DAILY_LIMIT + 1)


if __name__ == "__main__":
    unittest.main()
