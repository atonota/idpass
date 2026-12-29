"""ID-P222 (IP-B10): a customer registers an application from the panel page.

The page is control/idpass_cloud/www/idpass-apps. Frappe calls its get_context() on every
load. The form posts to idpass_cloud.applications.register and then reloads the page. After
the reload the page reads the list again on the server and shows the application number.

Frappe is not installed here. A small isolated stand-in plays the Frappe module. The same
in-memory table is used for the register call and for the reload. All data is made up.
"""

import importlib.util
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

import jinja2

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from control.idpass_cloud import console
from control.idpass_cloud.applications import register_application

PAGE_DIR = ROOT / "control" / "idpass_cloud" / "www" / "idpass-apps"

ADA_ADMIN = "yonetici@ada.example"
BORA_ADMIN = "yonetici@bora.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
ADA_ID = "idpass-" + "a" * 32
BORA_ID = "idpass-" + "b" * 32


def load_page():
    # The real module name has a hyphen, as Frappe imports it from the folder name.
    spec = importlib.util.spec_from_file_location(
        "control.idpass_cloud.www.idpass-apps.index", PAGE_DIR / "index.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Redirect(Exception):
    pass


class FakeFrappe:
    """Only the Frappe calls the page and the endpoints use."""

    Redirect = Redirect

    def __init__(self, table, user, members):
        self.table = table
        self.members = members
        self.session = SimpleNamespace(user=user)
        self.local = SimpleNamespace(flags=SimpleNamespace(redirect_location=None))
        self.sessions = SimpleNamespace(get_csrf_token=lambda: "deneme-csrf")
        # This site has no connection to the identity service, so a guest gets the page of Frappe.
        self.db = SimpleNamespace(get_value=lambda doctype, *_args, **_kwargs: None)

    def get_all(self, doctype, filters=None, pluck=None, fields=None):
        if doctype == console.MEMBER_DOCTYPE:
            return [m["organization"] for m in self.members if m["user"] == filters["user"]]
        if doctype == console.APPLICATION_DOCTYPE:
            wanted = filters["organization"][1]
            return [
                {k: row[k] for k in fields}
                for row in self.table.records
                if row["organization"] in wanted
            ]
        raise LookupError(doctype)

    def has_permission(self, doctype, ptype=None, doc=None, user=None):
        return any(m["user"] == user and m["organization"] == doc for m in self.members)


class Table:
    """The Idpass Application table, shared by the register call and every reload."""

    def __init__(self):
        self.records = []

    def lock_organization(self, organization):
        return organization in (ADA, BORA)

    def has_application(self, organization, key, environment):
        return any(
            r["organization"] == organization and r["name_key"] == key and r["environment"] == environment
            for r in self.records
        )

    def client_id_taken(self, client_id):
        return any(r["client_id"] == client_id for r in self.records)

    def insert(self, **record):
        self.records.append(dict(record))
        return dict(record)


class Admin:
    def __init__(self, user, organization):
        self.user = user
        self.organization = organization

    def current_user(self):
        return self.user

    def has_write_permission(self, user, organization):
        return (user, organization) == (self.user, self.organization)

    def is_admin_member(self, user, organization):
        return (user, organization) == (self.user, self.organization)


MEMBERS = [
    {"user": ADA_ADMIN, "organization": ADA},
    {"user": BORA_ADMIN, "organization": BORA},
]


def register(table, user, organization, name, client_id):
    admin = Admin(user, organization)
    return register_application(
        {"organization": organization, "application_name": name},
        session=admin,
        access=admin,
        store=table,
        token=lambda: client_id,
    )


def open_page(table, user):
    """One page load: Frappe builds the context, then renders the template."""
    page = load_page()
    fake = FakeFrappe(table, user, MEMBERS)
    context = SimpleNamespace()
    with mock.patch.object(console, "_frappe", fake):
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
    html = env.get_template("index.html").render(**vars(context))
    return page, context, html


class IdP222Test(unittest.TestCase):
    def test_id_p222_a_record_stays_after_reload_and_shows_number(self):
        table = Table()
        _, before, html_before = open_page(table, ADA_ADMIN)
        self.assertEqual(before.organizations, [{"organization": ADA, "applications": []}])
        self.assertIn('action="/api/method/idpass_cloud.applications.register"', html_before)
        self.assertIn('name="application_name"', html_before)
        self.assertIn(f'value="{ADA}"', html_before)
        self.assertIn('data-csrf="deneme-csrf"', html_before)

        saved = register(table, ADA_ADMIN, ADA, "Portal", ADA_ID)
        self.assertEqual(saved["client_id"], ADA_ID)

        # The reload is a new page load that reads the table again on the server.
        page, after, html = open_page(table, ADA_ADMIN)
        self.assertEqual(page.no_cache, 1)
        self.assertEqual(after.organizations, [{
            "organization": ADA,
            "applications": [{"client_id": ADA_ID, "application_name": "Portal", "environment": "test"}],
        }])
        self.assertIn(ADA_ID, html)
        self.assertIn("Portal", html)

    def test_id_p222_b_second_organization_is_not_listed(self):
        table = Table()
        register(table, BORA_ADMIN, BORA, "Bora Gizli", BORA_ID)
        register(table, ADA_ADMIN, ADA, "Portal", ADA_ID)

        _, context, html = open_page(table, ADA_ADMIN)
        self.assertEqual([o["organization"] for o in context.organizations], [ADA])
        for secret in (BORA, BORA_ID, "Bora Gizli"):
            self.assertNotIn(secret, html)
        self.assertIn(ADA_ID, html)

    def test_id_p222_c_guest_goes_to_login(self):
        page = load_page()
        fake = FakeFrappe(Table(), "Guest", MEMBERS)
        with mock.patch.object(console, "_frappe", fake):
            with self.assertRaises(Redirect):
                page.get_context(SimpleNamespace())
        self.assertEqual(fake.local.flags.redirect_location, "/login?redirect-to=%2Fidpass-apps")

    def test_id_p222_d_names_are_escaped(self):
        table = Table()
        register(table, ADA_ADMIN, ADA, '<img src=x onerror="alert(1)">', ADA_ID)
        _, _, html = open_page(table, ADA_ADMIN)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;img src=x", html)

    def test_id_p222_e_read_failure_shows_message_without_rows(self):
        table = Table()
        table.records.append({"organization": BORA, "client_id": BORA_ID,
                              "application_name": "Bora Gizli", "environment": "test", "name_key": "x"})

        class Leaky(FakeFrappe):
            def get_all(self, doctype, filters=None, pluck=None, fields=None):
                if doctype == console.APPLICATION_DOCTYPE:  # a broken query ignores the filter
                    return [{k: r[k] for k in fields} for r in self.table.records]
                return super().get_all(doctype, filters=filters, pluck=pluck, fields=fields)

        page = load_page()
        context = SimpleNamespace()
        with mock.patch.object(console, "_frappe", Leaky(table, ADA_ADMIN, MEMBERS)):
            page.get_context(context)
        self.assertEqual(context.organizations, [])
        self.assertEqual(context.read_error, "Uygulamalar okunamadı")


if __name__ == "__main__":
    unittest.main()
