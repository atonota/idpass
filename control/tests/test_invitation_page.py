"""The page /invitations: a person sees and accepts only their own invitations.

Frappe is not installed here. The isolated in-memory site from test_id_p272 plays Frappe and
enforces the real DocType permission rules. All data is made up (.example). This is not a live
acceptance test.
"""

from __future__ import annotations

import html.parser
import importlib.util
import pathlib
import sys
import types
import unittest

import jinja2

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.idpass_cloud import applications, callbacks, hooks, organizations, team
from control.tests.test_id_p272 import (
    OWNER_ADA,
    OWNER_BORA,
    SYSTEM_ADMIN,
    IsolatedFrappeSite,
    patched_frappe,
)

PAGE_DIR = ROOT / "control" / "idpass_cloud" / "www" / "invitations"
ACCEPT_URL = "/api/method/idpass_cloud.team.accept"
ADDRESS_URL = "/api/method/idpass_cloud.callbacks.add"
DEV = "gelistirici@ada.example"
STRANGER = "baskasi@ada.example"
CALLBACK = "https://portal.ada.example/geri"
SCRIPT_NAME = "<script>alert(1)</script>"


class Redirect(Exception):
    pass


def load_page():
    # Frappe imports the page from the folder name, which has a hyphen.
    spec = importlib.util.spec_from_file_location(
        "control.idpass_cloud.www.invitations.index", PAGE_DIR / "index.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FormReader(html.parser.HTMLParser):
    """Collects every form with its attributes and named fields."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self.open = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.forms.append({"attrs": attrs, "fields": {}})
            self.open = True
        elif self.open and tag == "input" and attrs.get("name"):
            self.forms[-1]["fields"][attrs["name"]] = attrs.get("value")

    def handle_endtag(self, tag):
        if tag == "form":
            self.open = False

    def to(self, action):
        return [form for form in self.forms if form["attrs"].get("action") == action]


class InvitationPageTest(unittest.TestCase):
    def setUp(self):
        self.site = IsolatedFrappeSite()
        for index, user in enumerate((OWNER_ADA, OWNER_BORA, DEV, STRANGER)):
            self.site.add_user(user, subject=f"kc-sub-davet-{index}", roles=())
        self.site.add_user(SYSTEM_ADMIN, subject="kc-sub-davet-sys", roles=("System Manager",))
        self.site.Redirect = Redirect
        self.site.local = types.SimpleNamespace(flags=types.SimpleNamespace(redirect_location=None))
        self.site.sessions = types.SimpleNamespace(get_csrf_token=lambda: "deneme-csrf")
        self.site.request = types.SimpleNamespace(method="GET")
        self.site.form_dict = {}
        patched = patched_frappe(self.site)
        patched.__enter__()
        self.addCleanup(patched.__exit__, None, None, None)

    def application(self, owner=OWNER_ADA, company="Ada Yazılım", name="Portal"):
        self.site.sign_in(owner)
        rows = [r for r in self.site.tables["Idpass Organization"] if r["owner"] == owner]
        organization = (
            rows[0]["name"] if rows else organizations.create_organization(organization_name=company)["name"]
        )
        return applications.register(organization=organization, application_name=name)["client_id"]

    def invite(self, client_id, email=DEV, owner=OWNER_ADA):
        self.site.sign_in(owner)
        team.invite(client_id=client_id, email=email)

    def context(self, user, form=None):
        self.site.sign_in(user)
        self.site.form_dict = dict(form or {})
        context = types.SimpleNamespace()
        load_page().get_context(context)
        return context

    def render(self, context):
        env = jinja2.Environment(
            loader=jinja2.ChoiceLoader([
                jinja2.FileSystemLoader(str(PAGE_DIR)),
                jinja2.DictLoader({
                    "templates/web.html": (
                        "{% block title %}{% endblock %}{% block style %}{% endblock %}"
                        "{% block page_content %}{% endblock %}{% block script %}{% endblock %}"
                    )
                }),
            ]),
            autoescape=False,  # Frappe web pages do not autoescape. The template must escape.
        )
        rendered = env.get_template("index.html").render(**vars(context))
        forms = FormReader()
        forms.feed(rendered)
        return rendered, forms

    def test_the_address_carries_no_product_name_and_the_old_one_leads_to_it(self):
        self.assertEqual(team.INVITATIONS_ROUTE, "/" + PAGE_DIR.name)
        self.assertNotIn("idpass", team.INVITATIONS_ROUTE)
        self.assertFalse((PAGE_DIR.parent / "idpass-invitations").exists())
        # A fixed target on this site, so the old address cannot send anybody elsewhere.
        self.assertEqual(
            hooks.website_redirects, [{"source": "/idpass-invitations", "target": team.INVITATIONS_ROUTE}]
        )

    def test_the_invited_person_sees_accepts_and_then_adds_an_address(self):
        client_id = self.application()
        self.invite(client_id)

        context = self.context(DEV)
        self.assertEqual(load_page().no_cache, 1)
        self.assertEqual(
            context.waiting,
            [{
                "client_id": client_id,
                "application_name": "Portal",
                "organization_name": "Ada Yazılım",
                "environment": "test",
                "disabled": False,
            }],
        )
        self.assertEqual(context.accepted, [])
        rendered, forms = self.render(context)
        self.assertIn("Portal", rendered)
        self.assertIn("Ada Yazılım", rendered)
        self.assertIn(DEV, rendered)
        (accept,) = forms.to(ACCEPT_URL)
        self.assertEqual(accept["fields"], {"client_id": client_id})
        self.assertEqual(accept["attrs"]["method"], "post")
        self.assertEqual(accept["attrs"]["data-csrf"], "deneme-csrf")
        self.assertEqual(forms.to(ADDRESS_URL), [])

        # Opening the page accepts nothing.
        self.assertEqual(self.site.tables["Idpass Application Developer"][0]["status"], "Invited")
        with self.assertRaises(self.site.PermissionError):
            callbacks.add(client_id=client_id, redirect_uri=CALLBACK)

        self.assertEqual(team.accept(client_id=client_id)["status"], "Accepted")
        callbacks.add(client_id=client_id, redirect_uri=CALLBACK)

        after = self.context(DEV)
        self.assertEqual(after.waiting, [])
        self.assertEqual(len(after.accepted), 1)
        self.assertEqual(after.accepted[0]["redirect_uris"], [CALLBACK])
        self.assertIs(after.accepted[0]["disabled"], False)
        rendered, forms = self.render(after)
        self.assertEqual(forms.to(ACCEPT_URL), [])
        (address,) = forms.to(ADDRESS_URL)
        self.assertEqual(set(address["fields"]), {"client_id", "redirect_uri"})
        self.assertEqual(address["fields"]["client_id"], client_id)
        self.assertEqual(address["attrs"]["data-csrf"], "deneme-csrf")
        self.assertIn(CALLBACK, rendered)
        self.assertIn(client_id, rendered)

    def test_nobody_else_sees_or_accepts_the_invitation(self):
        client_id = self.application()
        self.invite(client_id)
        self.application(owner=OWNER_BORA, company="Bora Yazılım", name="Mağaza")
        for user in (STRANGER, OWNER_BORA, OWNER_ADA, SYSTEM_ADMIN):
            with self.subTest(user=user):
                context = self.context(user)
                self.assertEqual((context.waiting, context.accepted), ([], []))
                rendered, forms = self.render(context)
                for secret in (client_id, "Portal", "Ada Yazılım", DEV):
                    self.assertNotIn(secret, rendered)
                self.assertEqual(forms.forms, [])
                with self.assertRaises(self.site.PermissionError):
                    team.accept(client_id=client_id)
        self.assertEqual(self.site.tables["Idpass Application Developer"][0]["status"], "Invited")

    def test_a_person_with_two_invitations_accepts_only_the_chosen_one(self):
        first = self.application()
        second = self.application(name="Mağaza")
        self.invite(first)
        self.invite(second)
        self.invite(first, email=STRANGER)
        self.site.sign_in(DEV)
        team.accept(client_id=first)
        context = self.context(DEV)
        self.assertEqual([row["client_id"] for row in context.waiting], [second])
        self.assertEqual([row["client_id"] for row in context.accepted], [first])
        self.assertEqual([row["client_id"] for row in self.context(STRANGER).waiting], [first])

    def test_the_request_cannot_name_another_person(self):
        client_id = self.application()
        self.invite(client_id)
        # The link is forwarded by hand, and mail tools add fields to it. They have no effect.
        for form in ({"user": DEV}, {"email": DEV}, {"client_id": client_id}, {"utm_source": "x"}):
            with self.subTest(form=form):
                self.assertEqual(self.context(STRANGER, form).waiting, [])
                self.assertEqual(len(self.context(DEV, form).waiting), 1)
        with self.assertRaises(self.site.ValidationError):
            team.mine(user=DEV)

    def test_a_guest_goes_to_the_login_page_and_comes_back(self):
        with self.assertRaises(Redirect):
            self.context("Guest")
        self.assertEqual(self.site.local.flags.redirect_location, "/login?redirect-to=%2Finvitations")

    def test_an_accepted_right_of_another_account_is_not_shown(self):
        client_id = self.application()
        self.invite(client_id)
        self.site.sign_in(DEV)
        team.accept(client_id=client_id)
        self.site.tables["Idpass Application Developer"][0]["accepted_by"] = STRANGER
        context = self.context(DEV)
        self.assertEqual((context.waiting, context.accepted), ([], []))

    def test_an_application_that_moved_to_another_organization_is_not_shown(self):
        client_id = self.application()
        self.invite(client_id)
        self.site.tables["Idpass Application"][0]["organization"] = "ORG-BASKA"
        self.assertEqual(self.context(DEV).waiting, [])
        with self.assertRaises(self.site.PermissionError):
            team.accept(client_id=client_id)

    def test_a_closed_application_takes_no_address_and_no_new_acceptance(self):
        client_id = self.application()
        self.invite(client_id)
        self.invite(client_id, email=STRANGER)
        self.site.sign_in(DEV)
        team.accept(client_id=client_id)
        self.site.tables["Idpass Application"][0]["disabled"] = 1

        for user in (DEV, STRANGER):
            with self.subTest(user=user):
                context = self.context(user)
                (item,) = context.waiting + context.accepted
                self.assertIs(item["disabled"], True)
                rendered, forms = self.render(context)
                self.assertEqual(forms.forms, [])
                self.assertIn("Portal", rendered)
                self.assertIn("Bu uygulama kapalı.", rendered)

        # A plain read after the lock may still see the value from before a closing at the same moment.
        real = self.site.db.get_value

        def old_plain_read(doctype, filters, fields="name", as_dict=False, for_update=False):
            if doctype == "Idpass Application" and fields == "disabled" and not for_update:
                return 0
            return real(doctype, filters, fields, as_dict=as_dict, for_update=for_update)

        self.site.db.get_value = old_plain_read

        # The server keeps the same promise for a page that was opened earlier.
        for user in (DEV, OWNER_ADA):
            with self.subTest(address=user):
                self.site.sign_in(user)
                with self.assertRaisesRegex(self.site.ValidationError, "uygulama kapalı") as caught:
                    callbacks.add(client_id=client_id, redirect_uri=CALLBACK)
                # The page reads this name and does not mark a correct address as wrong.
                self.assertEqual(type(caught.exception).__name__, "ApplicationClosed")
        self.assertEqual(self.site.tables["Idpass Redirect URI"], [])
        self.site.sign_in(STRANGER)
        with self.assertRaisesRegex(self.site.ValidationError, "uygulama kapalı"):
            team.accept(client_id=client_id)
        self.assertEqual(
            [row["status"] for row in self.site.tables["Idpass Application Developer"]],
            ["Accepted", "Invited"],
        )
        # A person without a right does not learn that the application is closed.
        self.site.sign_in(OWNER_BORA)
        for call in (
            lambda: callbacks.add(client_id=client_id, redirect_uri=CALLBACK),
            lambda: team.accept(client_id=client_id),
        ):
            with self.assertRaises(self.site.PermissionError):
                call()

    def test_accepting_again_is_a_success_only_for_the_same_account(self):
        client_id = self.application()
        self.invite(client_id)
        self.site.sign_in(DEV)
        team.accept(client_id=client_id)
        self.assertEqual(team.accept(client_id=client_id)["status"], "Accepted")
        self.site.tables["Idpass Application Developer"][0]["accepted_by"] = STRANGER
        for user in (DEV, STRANGER):
            with self.subTest(user=user):
                self.site.sign_in(user)
                with self.assertRaises(self.site.PermissionError):
                    team.accept(client_id=client_id)

    def test_an_account_with_capital_letters_gets_its_own_invitation(self):
        client_id = self.application()
        self.invite(client_id)
        account = "Gelistirici@Ada.example"
        self.assertEqual(len(self.context(account).waiting), 1)
        team.accept(client_id=client_id)
        self.assertEqual(self.site.tables["Idpass Application Developer"][0]["accepted_by"], account)
        self.assertEqual(len(self.context(account).accepted), 1)
        # The right is bound to the exact account that accepted it.
        self.assertEqual(self.context(DEV).accepted, [])

    def test_an_account_without_an_email_has_no_invitation(self):
        context = self.context("Administrator")
        self.assertEqual((context.waiting, context.accepted, context.read_error), ([], [], None))

    def test_a_foreign_row_or_a_failed_read_gives_nothing(self):
        class Session:
            def current_user(self):
                return DEV

        good = {
            "client_id": "idpass-" + "a" * 32, "application_name": "Portal", "organization_name": "Ada",
            "environment": "test", "user": DEV, "status": "Invited", "disabled": 0,
        }

        def read(rows):
            def invitations_for(user):
                if isinstance(rows, Exception):
                    raise rows
                return rows

            return team.my_invitations(
                {}, session=Session(), store=types.SimpleNamespace(invitations_for=invitations_for)
            )

        self.assertEqual(len(read([good])["waiting"]), 1)
        for rows in ([good, {**good, "user": STRANGER}], [{**good, "status": "x"}], RuntimeError("db")):
            with self.subTest(rows=rows), self.assertRaises(team.ReadFailed) as caught:
                read(rows)
            self.assertIs(caught.exception.temporary, True)

    def test_an_address_error_says_what_to_change(self):
        for value, part in (
            ("http://ada.example/geri", "https:// ile başlamalı"),
            ("https://ada.example", "sonra / yazın"),
            ("https://Ada.example/geri", "küçük harfle"),
            ("https://ada.example/geri#a", "# işareti"),
            ("https://*.ada.example/geri", "* işareti"),
            ("https://ada.example:443/geri", ":443"),
            ("https://ada.example/a b", "boşluk"),
            ("https://kisi@ada.example/geri", "@ işareti"),
        ):
            with self.subTest(value=value), self.assertRaises(callbacks.InvalidRedirect) as caught:
                callbacks.validate_redirect_uri(value)
            self.assertIn(part, str(caught.exception))

    def test_names_are_escaped(self):
        client_id = self.application(company="Ada & Ortak", name="Portal")
        self.invite(client_id)
        self.site.tables["Idpass Application"][0]["application_name"] = SCRIPT_NAME
        rendered, _ = self.render(self.context(DEV))
        self.assertNotIn(SCRIPT_NAME, rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertIn("Ada &amp; Ortak", rendered)

    def test_a_failed_read_shows_a_message_and_no_form(self):
        client_id = self.application()
        self.invite(client_id)
        self.site.tables["Idpass Organization"][0]["organization_name"] = None
        context = self.context(DEV)
        self.assertEqual(context.read_error, "Davetler okunamadı")
        rendered, forms = self.render(context)
        self.assertIn("Davetler okunamadı", rendered)
        self.assertEqual(forms.forms, [])

    def test_a_write_request_is_refused(self):
        self.site.request = types.SimpleNamespace(method="POST")
        with self.assertRaises(self.site.ValidationError):
            self.context(DEV)

    def test_the_endpoint_gives_the_same_list(self):
        client_id = self.application()
        self.invite(client_id)
        self.site.sign_in(DEV)
        self.assertEqual(
            team.mine(),
            {
                "waiting": [{
                    "client_id": client_id,
                    "application_name": "Portal",
                    "organization_name": "Ada Yazılım",
                    "environment": "test",
                    "disabled": False,
                }],
                "accepted": [],
            },
        )
        self.site.sign_out()
        with self.assertRaises(self.site.PermissionError):
            team.mine()


if __name__ == "__main__":
    unittest.main()
