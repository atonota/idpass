"""The page /invitations: a person sees and accepts only their own invitations.

Frappe is not installed here. The isolated in-memory site from test_id_p272 plays Frappe and
enforces the real DocType permission rules. All data is made up (.example). This is not a live
acceptance test.
"""

from __future__ import annotations

import ast
import html.parser
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import types
import unittest
import unittest.mock

import jinja2

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.idpass_cloud import applications, callbacks, hooks, invitation_texts, organizations, team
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


def shown_messages(module, endpoint):
    """Every fixed text that an endpoint and the functions it uses can show with a 417 or 503.

    Read from the source, so a new message cannot be forgotten. The page shows its own text for a 403.
    """
    functions = {}
    for node in ast.walk(ast.parse(pathlib.Path(module.__file__).read_text(encoding="utf-8"))):
        if isinstance(node, ast.FunctionDef):
            functions.setdefault(node.name, []).append(node)
    messages, seen, todo = set(), set(), [endpoint]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for node in (part for function in functions.get(name, []) for part in ast.walk(function)):
            if isinstance(node, (ast.Name, ast.Attribute)):
                todo.append(node.id if isinstance(node, ast.Name) else node.attr)
            if not isinstance(node, ast.Call):
                continue
            called = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
            kind = getattr(module, called, None)
            base = getattr(module, "CallbackError", None) or module.TeamError
            if isinstance(kind, type) and issubclass(kind, base):
                shown = node.args[:1] if kind not in (module.NotSignedIn, module.PermissionDenied) else []
            else:
                if called == "_bad" and not node.args:
                    messages.add(str(module._bad()))
                shown = {"_bad": node.args[:1], "throw": node.args[:1], "temporary_failure": node.args[1:2]}.get(called, [])
            for text in shown:
                if ast.unparse(text) in ("str(error)", "reason"):  # Passes on a text collected elsewhere.
                    continue
                messages.add(eval(compile(ast.Expression(text), called, "eval"), vars(module)))
    return messages


def key_tree(value):
    return {key: key_tree(part) for key, part in value.items()} if isinstance(value, dict) else None


def all_texts(value):
    return [text for part in value.values() for text in all_texts(part)] if isinstance(value, dict) else [value]


# Runs the real page script with one accept form and prints the error text after each answer.
ANSWER_DRIVER = """
const vm = require("node:vm");
const [script, answers] = [process.argv[1], JSON.parse(process.argv[2])];
const element = () => ({
  dataset: {}, textContent: "", listeners: {}, focus() {}, setAttribute() {}, removeAttribute() {},
  addEventListener(name, fn) { this.listeners[name] = fn; },
});
async function run([status, message]) {
  const [root, form, button, error, live] = Array.from({ length: 5 }, element);
  Object.assign(form, { action: "/x", dataset: { kind: "accept", csrf: "c" }, contains: () => true });
  form.querySelector = (what) => ({ "button[type=submit]": button, ".iiv-error": error, ".iiv-live": live })[what] || null;
  root.querySelectorAll = (what) => (what === "form[data-kind]" ? [form] : []);
  root.querySelector = () => element();
  const document = { ...element(), body: {}, activeElement: button, querySelector: () => root, getElementById: element };
  const data = message && { _server_messages: JSON.stringify([JSON.stringify({ message })]) };
  vm.runInNewContext(script, {
    document, URLSearchParams, history: {}, window: element(),
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    FormData: function () { return [["client_id", "a"]]; },
    fetch: async () => ({
      ok: false, status, json: async () => { if (!data) throw new Error("not JSON"); return data; },
    }),
  });
  form.listeners.submit({ preventDefault() {} });
  await new Promise((done) => setTimeout(done, 5));
  return error.textContent;
}
(async () => {
  const shown = [];
  for (const answer of answers) shown.push(await run(answer));
  process.stdout.write(JSON.stringify(shown));
})();
"""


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

    def context(self, user, form=None, browser=None):
        self.site.sign_in(user)
        self.site.form_dict = dict(form or {})
        if browser:
            self.site.request.accept_languages = types.SimpleNamespace(best=browser)
        # Frappe fills "boot" before it calls the page, so its language is already chosen there.
        context = types.SimpleNamespace(boot={"lang": "xx"})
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

    def test_a_guest_goes_straight_to_the_identity_service(self):
        # The login page of the site asks for a password that an invited person does not have.
        key = {"enable_social_login": 1, "client_id": "site", "base_url": "https://giris.example"}
        self.site.tables["Social Login Key"] = [{"name": "keycloak", **key}]
        asked = []
        self.site.get_attr = lambda path: lambda provider, back: asked.append((path, provider, back)) or "https://giris.example/auth?state=1"
        with self.assertRaises(Redirect) as raised:
            self.context("Guest", {"_lang": "en"})
        self.assertEqual(self.site.local.flags.redirect_location, "https://giris.example/auth?state=1&ui_locales=en")
        self.assertEqual(
            asked, [("frappe.utils.oauth.get_oauth2_authorize_url", "keycloak", "/invitations?_lang=en")]
        )
        # The address works once. A browser must not keep it, as it may do with a permanent redirect.
        self.assertEqual(raised.exception.args, (302,))
        for field in key:
            with self.subTest(field=field), self.assertRaises(Redirect):
                self.site.tables["Social Login Key"] = [{"name": "keycloak", **key, field: None}]
                self.context("Guest")
            self.assertEqual(self.site.local.flags.redirect_location, "/login?redirect-to=%2Finvitations")

    def test_a_person_can_choose_another_account(self):
        self.site.tables["Social Login Key"] = [
            {"name": "keycloak", "enable_social_login": 1, "client_id": "site", "base_url": "https://giris.example"}
        ]
        self.site.get_attr = lambda path: lambda provider, back: "https://giris.example/auth?state=1"
        for lang in invitation_texts.TEXTS:
            rendered, _forms = self.render(self.context(STRANGER, {"_lang": lang}))
            self.assertIn(f'href="/invitations?_lang={lang}&amp;_account=other"', rendered)
            for user in (STRANGER, "Guest"):
                with self.subTest(lang=lang, user=user), self.assertRaises(Redirect):
                    self.context(user, {"_lang": lang, "_account": "other"})
                self.assertEqual(
                    self.site.local.flags.redirect_location,
                    f"https://giris.example/auth?state=1&ui_locales={lang}&prompt=login",
                )

    def test_no_page_sends_a_guest_away_on_its_own(self):
        for page in sorted((ROOT / "control" / "idpass_cloud" / "www").glob("*/index.py")):
            with self.subTest(page=page.parent.name):
                self.assertNotIn("redirect_location", page.read_text(encoding="utf-8"))

    def test_no_page_shows_the_software_it_is_built_with(self):
        value = hooks.website_context["footer_powered"]
        self.assertTrue(value)  # Frappe replaces an empty value with its own name.
        self.assertEqual(value.strip(), "")
        icon = hooks.website_context["favicon"].removeprefix("/assets/idpass_cloud/")
        self.assertTrue((ROOT / "control" / "idpass_cloud" / "public" / icon).is_file())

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

    def test_the_page_speaks_the_language_of_the_person(self):
        for form, saved, browser, lang in (
            ({"_lang": "en"}, "tr", "tr", "en"),
            ({"_lang": "tr"}, "en", "en", "tr"),
            # Only the two exact values count. Anything else has no effect.
            ({"_lang": "EN"}, None, None, "tr"),
            ({"_lang": "de"}, None, "tr-TR", "tr"),
            ({"_lang": ["en"]}, None, None, "tr"),
            ({}, "en-GB", "tr", "en"),
            ({}, "tr", "en", "tr"),
            ({}, "de", "tr", "en"),
            ({}, None, "tr-TR", "tr"),
            ({}, None, "de-DE", "en"),
            ({}, None, "*", "tr"),
            ({}, None, None, "tr"),
        ):
            with self.subTest(form=form, saved=saved, browser=browser):
                # Frappe fills this from the system settings, so it does not tell what the person wants.
                self.site.local.lang = "de"
                self.site.request = types.SimpleNamespace(method="GET")
                self.site.db.set_value("User", DEV, "language", saved)
                context = self.context(DEV, form, browser)
                self.assertEqual((context.lang, context.boot["lang"], self.site.local.lang), (lang,) * 3)
                rendered, _ = self.render(context)
                self.assertRegex(rendered, rf'<main [^>]*\blang="{lang}"')
                other, name = ("tr", "Türkçe") if lang == "en" else ("en", "English")
                self.assertRegex(
                    rendered, rf'<a [^>]*href="/invitations\?_lang={other}" lang="{other}" hreflang="{other}">{name}</a>'
                )

    def test_a_guest_keeps_the_chosen_language_after_the_login(self):
        for form, target in (
            ({"_lang": "en"}, "%2Finvitations%3F_lang%3Den"),
            ({"_lang": "tr", "utm_source": "x"}, "%2Finvitations%3F_lang%3Dtr"),
            ({"_lang": "en&next=//sahte.example"}, "%2Finvitations"),
        ):
            with self.subTest(form=form), self.assertRaises(Redirect):
                self.context("Guest", form, "en")
            self.assertEqual(self.site.local.flags.redirect_location, "/login?redirect-to=" + target)

    def test_both_languages_have_the_same_texts(self):
        turkish, english = invitation_texts.TEXTS["tr"], invitation_texts.TEXTS["en"]
        self.assertEqual(key_tree(turkish), key_tree(english))
        for text in all_texts(english) + list(invitation_texts.SERVER_MESSAGES.values()):
            self.assertNotRegex(text, r"[çğıöşüÇĞİÖŞÜ]|Frappe|Keycloak")
        # The page puts the texts in without escaping.
        for text in all_texts(turkish) + all_texts(english):
            self.assertNotRegex(text, r"[<>&]")

    def test_the_english_page_has_no_turkish_text(self):
        first, second, closed = (self.application(name=name) for name in ("Portal", "Shop", "Old"))
        for client_id in (first, second, closed):
            self.invite(client_id)
        pages = [self.context(DEV, {"_lang": "en"}), self.context(STRANGER, {"_lang": "en"})]
        self.site.sign_in(DEV)
        team.accept(client_id=first)
        self.site.tables["Idpass Application"][1]["environment"] = "live"
        self.site.tables["Idpass Application"][2]["disabled"] = 1
        pages.append(self.context(DEV, {"_lang": "en"}))
        team.accept(client_id=second)
        self.site.tables["Idpass Application Developer"][2].update(status="Accepted", accepted_by=DEV)
        pages.append(self.context(DEV, {"_lang": "en"}))
        self.site.tables["Idpass Organization"][0]["organization_name"] = None
        pages.append(self.context(DEV, {"_lang": "en"}))
        for number, context in enumerate(pages):
            with self.subTest(page=number):
                rendered, _ = self.render(context)
                visible = re.sub(r"<style>.*?</style>", "", rendered, flags=re.DOTALL)
                visible = visible.replace("Ada Yazılım", "").replace(">Türkçe</a>", "")
                # The script knows the Turkish server messages only to translate them.
                visible = re.sub(r"var T = .*", "", visible)
                self.assertNotRegex(visible, r"[çğıöşüÇĞİÖŞÜ]|[Dd]avet|\b[Aa]dres\b|Kurum|Ortam|Deneme")
        self.assertIn("/invitations?_lang=en\">Try again</a>", rendered)

    def test_the_script_gets_its_texts_as_safe_json(self):
        for lang in ("tr", "en"):
            with self.subTest(lang=lang):
                rendered, _ = self.render(self.context(DEV, {"_lang": lang}))
                (line,) = re.findall(r"var T = (.*);\n", rendered)
                texts = json.loads(line)
                self.assertEqual(texts["accept"], invitation_texts.TEXTS[lang]["script"]["accept"])
                self.assertEqual(texts["server"], invitation_texts.SERVER_MESSAGES if lang == "en" else None)
        bad = {**invitation_texts.TEXTS["en"]["script"], "refused": "</script><!--\u2028&"}
        with unittest.mock.patch.dict(invitation_texts.TEXTS["en"], {"script": bad}):
            made = invitation_texts.script_json("en")
        self.assertNotRegex(made, r"[<>&\u2028]")
        self.assertEqual(json.loads(made)["refused"], bad["refused"])

    def test_the_script_never_shows_a_turkish_answer_on_the_english_page(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is not here")
        self.invite(self.application())
        closed = "Bu uygulama kapalı. Daveti kabul edemezsiniz."
        failed = "Davet kabul edilemedi"
        answers = [[417, closed], [417, "Yeni bir ileti"], [503, failed], [403, "Bu davet size ait değil"], [502, None]]

        def shown(lang):
            rendered, _ = self.render(self.context(DEV, {"_lang": lang}))
            (script,) = re.findall(r"<script>(.*)</script>", rendered, flags=re.DOTALL)
            out = subprocess.run(
                [node, "-e", ANSWER_DRIVER, script, json.dumps(answers)], check=True, capture_output=True, text=True
            )
            return json.loads(out.stdout)

        texts = {lang: invitation_texts.TEXTS[lang]["script"] for lang in ("tr", "en")}
        english, server = texts["en"], invitation_texts.SERVER_MESSAGES
        self.assertEqual(shown("en"), [
            server[closed],
            english["accept"]["failed"],
            server[failed].rstrip(".") + ". " + english["retry"],
            english["refused"],
            english["accept"]["unknown"],
        ])
        turkish = texts["tr"]
        self.assertEqual(shown("tr"), [
            closed,
            "Yeni bir ileti.",
            failed + ". " + turkish["retry"],
            turkish["refused"],
            turkish["accept"]["unknown"],
        ])

    def test_every_message_of_the_server_has_an_english_text(self):
        messages = shown_messages(callbacks, "add") | shown_messages(team, "accept")
        self.assertEqual(set(invitation_texts.SERVER_MESSAGES), messages)
        # Real answers, so that the reading above cannot silently miss a way to raise.
        client_id = self.application()
        self.invite(client_id)
        self.site.sign_in(DEV)
        team.accept(client_id=client_id)
        for uri in (
            None, "", "http://a.example/x", "https://a.example", "https://A.example/x", "https://a.example/x#a",
            "https://*.a.example/x", "https://a.example:443/x", "https://a.example/a b", "https://k@a.example/x",
            "https://a.example/../x", "https://a", "https://a.example/" + "x" * 2048,
        ):
            with self.subTest(uri=uri), self.assertRaises(self.site.ValidationError) as caught:
                callbacks.add(client_id=client_id, redirect_uri=uri)
            self.assertIn(str(caught.exception), messages)
        for call in (
            lambda: callbacks.add(client_id="?", redirect_uri=CALLBACK),
            lambda: callbacks.add(client_id=client_id, redirect_uri=CALLBACK, extra=1),
            lambda: team.accept(client_id="?"),
            lambda: team.accept(),
        ):
            with self.assertRaises(self.site.ValidationError) as caught:
                call()
            self.assertIn(str(caught.exception), messages)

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
