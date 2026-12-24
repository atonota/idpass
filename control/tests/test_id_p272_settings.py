"""ID-P272 (IP-B60): the separate settings page for one application's return address and environment.

The page is control/idpass_cloud/www/idpass-app-settings. The main list /idpass-apps is not
changed. The page reads the application with the existing applications.get_application() check.
Its form posts to the existing applications.set_environment endpoint. That endpoint checks the
return address with callbacks.validate_redirect_uri() and refuses a live to test switch (ID-146).
After a save the browser reloads the page, so the screen shows what the server stored.

Frappe and Keycloak are not installed here. The isolated in-memory site from test_id_p272 plays
Frappe and enforces the real DocType permission rules. All data is made up (.example). No real
key is made. This is not a live acceptance test.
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

from control.idpass_cloud import applications, callbacks, can_manage, organizations
from control.tests.test_id_p272 import (
    OWNER_ADA,
    OWNER_BORA,
    SYSTEM_ADMIN,
    IsolatedFrappeSite,
    patched_frappe,
)

PAGE_DIR = ROOT / "control" / "idpass_cloud" / "www" / "idpass-app-settings"
SET_URL = "/api/method/idpass_cloud.applications.set_environment"
TEST_CALLBACK = "https://portal.ada.example/geri"
LIVE_CALLBACK = "https://portal.ada.example/canli-geri"
ADA_MEMBER = "uye@ada.example"


class Redirect(Exception):
    pass


def load_page():
    # Frappe imports the page from the folder name, which has a hyphen.
    spec = importlib.util.spec_from_file_location(
        "control.idpass_cloud.www.idpass-app-settings.index", PAGE_DIR / "index.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FormReader(html.parser.HTMLParser):
    """Collects the settings form's action and its named fields."""

    def __init__(self):
        super().__init__()
        self.action = None
        self.fields = {}
        self.in_form = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "ia-settings":
            self.in_form = True
            self.action = attrs.get("action")
        elif self.in_form and tag == "input" and attrs.get("name"):
            self.fields.setdefault(attrs["name"], []).append(attrs)

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_form = False


class IdP272SettingsPageTest(unittest.TestCase):
    def setUp(self):
        self.site = IsolatedFrappeSite()
        self.site.add_user(OWNER_ADA, subject="kc-sub-ayar-ada-0001", roles=())
        self.site.add_user(OWNER_BORA, subject="kc-sub-ayar-bora-0002", roles=())
        self.site.add_user(ADA_MEMBER, subject="kc-sub-ayar-uye-0003", roles=())
        self.site.add_user(SYSTEM_ADMIN, subject="kc-sub-ayar-sys-0004", roles=("System Manager",))
        self.site.Redirect = Redirect
        self.site.local = types.SimpleNamespace(flags=types.SimpleNamespace(redirect_location=None))
        self.site.sessions = types.SimpleNamespace(get_csrf_token=lambda: "deneme-csrf")
        self.site.request = types.SimpleNamespace(method="GET")
        self.site.form_dict = {}

    def open_page(self, form=None):
        """One page load: Frappe builds the context, then renders the template."""
        self.site.form_dict = dict(form or {})
        self.site.local.flags.redirect_location = None
        page = load_page()
        context = types.SimpleNamespace()
        page.get_context(context)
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
        reader = FormReader()
        reader.feed(rendered)
        return page, context, rendered, reader

    def make_ada_app(self):
        self.site.sign_in(OWNER_ADA)
        org = organizations.create_organization(organization_name="Ada Yazılım")["name"]
        client_id = applications.register(organization=org, application_name="Portal")["client_id"]
        callbacks.add(client_id=client_id, redirect_uri=TEST_CALLBACK)
        return org, client_id

    def stored(self, client_id):
        row = next(r for r in self.site.tables["Idpass Application"] if r["client_id"] == client_id)
        name = row["name"]
        uris = [r["redirect_uri"] for r in self.site.tables["Idpass Redirect URI"] if r["application"] == name]
        return row["environment"], uris

    def test_id_p272_settings_a_owner_switches_to_live_and_choice_stays_after_relogin(self):
        with patched_frappe(self.site):
            org, client_id = self.make_ada_app()
            # The customer is an organization owner, not a system administrator.
            self.assertNotIn("System Manager", self.site.get_roles())
            self.assertFalse(can_manage())

            # Without a client id the page offers the user's own applications to choose from.
            _, picker, picker_html, _ = self.open_page()
            self.assertEqual(
                picker.applications,
                [{"organization": org, "application_name": "Portal", "client_id": client_id, "environment": "test", "disabled": False}],
            )
            self.assertIn(f'href="/idpass-app-settings?client_id={client_id}"', picker_html)

            page, before, html_before, form = self.open_page({"client_id": client_id})
            self.assertEqual(page.no_cache, 1)
            self.assertEqual(before.application["environment"], "test")
            self.assertEqual(before.application["redirect_uris"], [TEST_CALLBACK])
            self.assertEqual(form.action, SET_URL)
            self.assertIn('data-csrf="deneme-csrf"', html_before)
            self.assertIn(TEST_CALLBACK, html_before)
            # The form sends only fields the existing endpoint accepts.
            self.assertLessEqual(set(form.fields), applications.SWITCH_FIELDS)
            self.assertEqual(form.fields["client_id"][0]["value"], client_id)
            radios = {r["value"]: r for r in form.fields["environment"]}
            self.assertIn("checked", radios["test"])
            self.assertNotIn("checked", radios["live"])

            # Submit: the browser posts what the form holds to the existing endpoint.
            saved = applications.set_environment(
                client_id=client_id, environment="live", redirect_uri=LIVE_CALLBACK
            )
            self.assertEqual(saved["environment"], "live")
            self.assertEqual(self.stored(client_id), ("live", [TEST_CALLBACK, LIVE_CALLBACK]))

            # Sign out. A guest is sent to the login page and comes back to the same application.
            self.site.sign_out()
            with self.assertRaises(Redirect):
                self.open_page({"client_id": client_id})
            self.assertEqual(
                self.site.local.flags.redirect_location,
                f"/login?redirect-to=%2Fidpass-app-settings%3Fclient_id%3D{client_id}",
            )

            # Sign in again. The page reads the stored choice again on the server.
            self.site.sign_in(OWNER_ADA)
            _, after, html_after, form = self.open_page({"client_id": client_id})
            self.assertEqual(after.application["environment"], "live")
            self.assertEqual(after.application["redirect_uris"], [TEST_CALLBACK, LIVE_CALLBACK])
            radios = {r["value"]: r for r in form.fields["environment"]}
            self.assertIn("checked", radios["live"])
            # A live application cannot go back to test (ID-146), so the choice is closed.
            self.assertIn("disabled", radios["test"])
            self.assertIn(LIVE_CALLBACK, html_after)

    def test_id_p272_settings_b_second_organization_and_unauthorized_users_are_refused(self):
        with patched_frappe(self.site):
            org, client_id = self.make_ada_app()
            # An ordinary member of the same organization, not an administrator.
            self.site.tables["Idpass Organization Member"].append(
                {"name": "mem-uye", "owner": OWNER_ADA, "organization": org, "user": ADA_MEMBER, "role": "Member"}
            )

            self.site.sign_in(OWNER_BORA)
            organizations.create_organization(organization_name="Bora Yazılım")
            for user in (OWNER_BORA, ADA_MEMBER, SYSTEM_ADMIN):
                with self.subTest(user=user):
                    self.site.sign_in(user)
                    with self.assertRaises(self.site.PermissionError):
                        self.open_page({"client_id": client_id})
                    with self.assertRaises(self.site.PermissionError):
                        applications.set_environment(
                            client_id=client_id, environment="live", redirect_uri=LIVE_CALLBACK
                        )
                    self.assertEqual(self.stored(client_id), ("test", [TEST_CALLBACK]))

            # Only an administrator member sees the application in the picker.
            for user in (OWNER_BORA, ADA_MEMBER, SYSTEM_ADMIN):
                with self.subTest(picker=user):
                    self.site.sign_in(user)
                    _, picker, picker_html, _ = self.open_page()
                    self.assertEqual(picker.applications, [])
                    self.assertNotIn(client_id, picker_html)
                    self.assertNotIn("Portal", picker_html)

            # The owner's bad return address is refused by the existing check and changes nothing.
            self.site.sign_in(OWNER_ADA)
            for bad in ("http://portal.ada.example/geri", "https://*.ada.example/geri"):
                with self.subTest(bad=bad):
                    with self.assertRaises(self.site.ValidationError):
                        applications.set_environment(client_id=client_id, environment="live", redirect_uri=bad)
                    self.assertEqual(self.stored(client_id), ("test", [TEST_CALLBACK]))
            _, context, _, _ = self.open_page({"client_id": client_id})
            self.assertEqual(context.application["environment"], "test")

            # A malformed client id and a non-GET request are refused before any read.
            with self.assertRaises(self.site.ValidationError):
                self.open_page({"client_id": "../idpass-apps"})
            self.site.request = types.SimpleNamespace(method="POST")
            with self.assertRaises(self.site.ValidationError):
                self.open_page({"client_id": client_id})

    def test_id_p272_settings_d_closed_application_shows_no_form(self):
        with patched_frappe(self.site):
            _, client_id = self.make_ada_app()
            row = next(r for r in self.site.tables["Idpass Application"] if r["client_id"] == client_id)
            _, original, _, _ = self.open_page({"client_id": client_id})
            self.assertTrue(original.can_edit)
            row["disabled"] = 1
            with self.assertRaises(self.site.ValidationError):
                applications.set_environment(client_id=client_id, environment="live", redirect_uri=LIVE_CALLBACK)
            self.assertEqual(self.stored(client_id), ("test", [TEST_CALLBACK]))
            self.assertEqual(row["disabled"], 1)
            _, picker, picker_html, _ = self.open_page()
            self.assertTrue(picker.applications[0]["disabled"])
            self.assertIn("Kapalı", picker_html)
            _, context, rendered, form = self.open_page({"client_id": client_id})
            self.assertFalse(context.can_edit)
            self.assertIsNone(form.action)
            self.assertNotIn('name="environment"', rendered)
            self.assertIn("Bu uygulama kapalı", rendered)
            self.assertIn(TEST_CALLBACK, rendered)

    def test_id_p272_settings_c_names_and_addresses_are_escaped(self):
        with patched_frappe(self.site):
            self.site.sign_in(OWNER_ADA)
            org = organizations.create_organization(organization_name="Ada Yazılım")["name"]
            name = '<img src=x onerror="alert(1)">'
            client_id = applications.register(organization=org, application_name=name)["client_id"]
            _, _, rendered, _ = self.open_page({"client_id": client_id})
            self.assertNotIn(name, rendered)
            self.assertIn("&lt;img src=x onerror=&#34;alert(1)&#34;&gt;", rendered)
            # With no saved address the form asks for one before a live switch.
            self.assertIn('name="redirect_uri"', rendered)


if __name__ == "__main__":
    unittest.main()
