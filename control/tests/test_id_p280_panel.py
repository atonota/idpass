"""ID-P280 (IP-B68): customer panel page /idpass-disable for closing a selected application.

The page lists only the signed-in administrator's writable organizations via
console.list_applications() and posts the selected client_id to
idpass_cloud.applications.disable. Closing one test application stops new sessions and token
refreshes for that client in the isolated test double while leaving every other application open.

Neither a live Frappe site nor a live Keycloak server runs here; all data is isolated test data.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

import jinja2

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

PAGE_DIR = ROOT / "control" / "idpass_cloud" / "www" / "idpass-disable"
SPEC = importlib.util.spec_from_file_location(
    "control.idpass_cloud.www.idpass-disable.index", PAGE_DIR / "index.py"
)
page = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(page)
# Use the modules loaded by the page so pytest collection order never duplicates classes.
applications = page._applications
console = page._console
client_sync = importlib.import_module(applications.__package__ + ".client_sync")
KeycloakClientAdmin = client_sync.KeycloakClientAdmin
SyncFailed = client_sync.SyncFailed
sync_application = client_sync.sync_application

ADA = "ORG-ADA"
BORA = "ORG-BORA"
ADA_ADMIN = "yonetici@ada.deneme.example"
ADA_VIEWER = "okuyucu@ada.deneme.example"
ADA_DEV = "gelistirici@ada.deneme.example"
BORA_ADMIN = "yonetici@bora.deneme.example"
ADA_TARGET = "idpass-" + "a" * 32
ADA_OTHER = "idpass-" + "b" * 32
BORA_APP = "idpass-" + "c" * 32
CSRF = "deneme-csrf-p280"


def load_page():
    return page


class FakeKeycloak:
    """In-memory stand-in for Keycloak admin and token/refresh checks on test data."""

    def __init__(self):
        self.clients = {
            "kc-ada-1": {"id": "kc-ada-1", "clientId": ADA_TARGET, "enabled": True, "publicClient": True},
            "kc-ada-2": {"id": "kc-ada-2", "clientId": ADA_OTHER, "enabled": True, "publicClient": True},
            "kc-bora-1": {"id": "kc-bora-1", "clientId": BORA_APP, "enabled": True, "publicClient": True},
        }
        self.updates = []

    def find_clients(self, client_id):
        return [json.loads(json.dumps(c)) for c in self.clients.values() if c["clientId"] == client_id]

    def update_client(self, uuid, representation):
        self.updates.append(uuid)
        self.clients[uuid] = {**json.loads(json.dumps(representation)), "id": uuid}

    def _enabled(self, client_id):
        return any(c["clientId"] == client_id and c.get("enabled") is True for c in self.clients.values())

    def new_session(self, client_id):
        return self._enabled(client_id)

    def refresh(self, client_id):
        return self._enabled(client_id)


class FakeTable:
    """Shared in-memory table backing both list and disable operations."""

    def __init__(self):
        self.organizations = {ADA, BORA}
        self.members = [
            {"organization": ADA, "user": ADA_ADMIN, "role": "Admin", "read": True, "write": True},
            {"organization": ADA, "user": ADA_VIEWER, "role": "Member", "read": True, "write": False},
            {"organization": BORA, "user": BORA_ADMIN, "role": "Admin", "read": True, "write": True},
        ]
        self.apps = {
            "app-1": {
                "name": "app-1",
                "organization": ADA,
                "application_name": "Ada Deneme Portal",
                "name_key": "ada deneme portal",
                "client_id": ADA_TARGET,
                "public_client": 1,
                "environment": "test",
                "keycloak_id": "kc-ada-1",
                "disabled": 0,
            },
            "app-2": {
                "name": "app-2",
                "organization": ADA,
                "application_name": "Ada İkinci Uygulama",
                "name_key": "ada ikinci uygulama",
                "client_id": ADA_OTHER,
                "public_client": 1,
                "environment": "test",
                "keycloak_id": "kc-ada-2",
                "disabled": 0,
            },
            "app-3": {
                "name": "app-3",
                "organization": BORA,
                "application_name": "Bora Gizli Uygulama",
                "name_key": "bora gizli uygulama",
                "client_id": BORA_APP,
                "public_client": 1,
                "environment": "test",
                "keycloak_id": "kc-bora-1",
                "disabled": 0,
            },
        }
        self.queried_list_orgs = []


class FakeDb:
    def __init__(self, table: FakeTable):
        self.table = table

    def exists(self, doctype, filters):
        if doctype == applications.MEMBER_DOCTYPE:
            return any(
                m["organization"] == filters["organization"]
                and m["user"] == filters["user"]
                and m["role"] == filters["role"]
                for m in self.table.members
            )
        if doctype == applications.APPLICATION_DOCTYPE:
            return any(
                all(app.get(k) == v for k, v in filters.items())
                for app in self.table.apps.values()
            )
        raise LookupError(doctype)

    def get_value(self, doctype, filters, fieldname, as_dict=False, for_update=False):
        if doctype == applications.ORGANIZATION_DOCTYPE:
            org = filters if isinstance(filters, str) else filters.get("name")
            if org in self.table.organizations and fieldname == "name":
                return org
            return None
        if doctype == applications.APPLICATION_DOCTYPE:
            row = None
            if isinstance(filters, str):
                row = self.table.apps.get(filters)
            elif isinstance(filters, dict):
                for candidate in self.table.apps.values():
                    if all(candidate.get(k) == v for k, v in filters.items()):
                        row = candidate
                        break
            if row is None:
                return None
            if as_dict and isinstance(fieldname, list):
                return {k: row.get(k) for k in fieldname}
            if isinstance(fieldname, str):
                return row.get(fieldname)
        raise LookupError((doctype, filters, fieldname))

    def commit(self):
        pass

    def rollback(self):
        pass

    def sql(self, _query, _values=()):
        return ((1,),)

    def set_value(self, doctype, name, fieldname, value):
        if doctype == applications.APPLICATION_DOCTYPE and name in self.table.apps:
            self.table.apps[name][fieldname] = value
            return
        raise LookupError((doctype, name, fieldname))


class FakeFrappe:
    PermissionError = PermissionError
    ValidationError = ValueError
    DuplicateEntryError = RuntimeError

    def __init__(self, table: FakeTable, user: str, *, form_dict=None, method="GET", csrf_token=CSRF):
        self.table = table
        self.db = FakeDb(table)
        self.session = SimpleNamespace(user=user)
        self.form_dict = {} if form_dict is None else form_dict
        self.request = SimpleNamespace(method=method)
        self.sessions = SimpleNamespace(get_csrf_token=lambda: csrf_token)

    def throw(self, message, exc=ValueError):
        raise exc(message)

    def get_all(self, doctype, filters=None, pluck=None, fields=None, order_by=None):
        if doctype == console.MEMBER_DOCTYPE:
            return [m["organization"] for m in self.table.members if m["user"] == filters["user"]]
        if doctype == console.APPLICATION_DOCTYPE:
            wanted = list(filters["organization"][1])
            self.table.queried_list_orgs.append(wanted)
            return [
                {k: app[k] for k in fields}
                for app in self.table.apps.values()
                if app["organization"] in wanted
            ]
        raise LookupError(doctype)

    def has_permission(self, doctype, ptype=None, doc=None, user=None):
        if doctype == applications.ORGANIZATION_DOCTYPE:
            for member in self.table.members:
                if member["user"] == user and member["organization"] == doc:
                    return bool(member["write"] if ptype == "write" else member["read"])
            return False
        raise LookupError(doctype)


def render_page(table: FakeTable, user: str, *, form_dict=None, method="GET", csrf_token=CSRF):
    page = load_page()
    fake = FakeFrappe(table, user, form_dict=form_dict, method=method, csrf_token=csrf_token)
    context = SimpleNamespace()
    with mock.patch.object(page, "_frappe", fake):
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
        autoescape=False,  # Frappe web pages do not autoescape; the template must escape.
    )
    html = env.get_template("index.html").render(**vars(context))
    return page, context, html


def post_disable_from_panel(
    page, table: FakeTable, keycloak: FakeKeycloak, user: str, body, *, csrf=CSRF, expected_csrf=CSRF
):
    fake = FakeFrappe(table, user, method="POST", csrf_token=expected_csrf)
    return page.submit_disable(
        body,
        csrf_token=csrf,
        expected_csrf=fake.sessions.get_csrf_token(),
        session=applications.FrappeSessionUser(fake),
        access=applications.FrappeOrganizationAccess(fake),
        store=applications.FrappeApplicationStore(fake),
        keycloak=keycloak,
    )


class IdP280PanelTest(unittest.TestCase):
    def test_id_p280_panel_a_admin_closes_only_selected_test_client(self):
        table, keycloak = FakeTable(), FakeKeycloak()
        page, before, html_before = render_page(table, ADA_ADMIN)

        self.assertEqual(page.no_cache, 1)
        self.assertEqual(before.no_cache, 1)
        self.assertEqual([org["organization"] for org in before.organizations], [ADA])
        self.assertEqual(table.queried_list_orgs, [[ADA]])
        self.assertIn('action="/api/method/idpass_cloud.applications.disable"', html_before)
        self.assertIn('data-list-url="/api/method/idpass_cloud.console.applications"', html_before)
        self.assertIn(f'data-csrf="{CSRF}"', html_before)
        self.assertIn(f'value="{ADA_TARGET}"', html_before)
        self.assertIn(f'value="{ADA_OTHER}"', html_before)
        self.assertNotIn(" checked", html_before)
        for hidden in (BORA, BORA_APP, "Bora Gizli Uygulama"):
            self.assertNotIn(hidden, html_before)

        # Before closing, both clients can start sessions and refresh access.
        self.assertTrue(keycloak.new_session(ADA_TARGET))
        self.assertTrue(keycloak.refresh(ADA_TARGET))
        self.assertTrue(keycloak.new_session(ADA_OTHER))

        result = post_disable_from_panel(
            page, table, keycloak, ADA_ADMIN, {"client_id": ADA_TARGET}
        )
        self.assertEqual(
            result,
            {"organization": ADA, "client_id": ADA_TARGET, "environment": "test", "disabled": True},
        )

        # Closed test client gets no new session, its old refresh stops, and sync cannot reopen it.
        self.assertFalse(keycloak.new_session(ADA_TARGET))
        self.assertFalse(keycloak.refresh(ADA_TARGET))
        self.assertEqual(table.apps["app-1"]["disabled"], 1)

        class SyncStore:
            def lock_application(self, cid):
                return cid == ADA_TARGET

            def get_application(self, cid):
                return {**table.apps["app-1"], "redirect_uris": ["https://ada.deneme.example/geri"]}

            def mark_synced(self, cid, kc_id):
                raise AssertionError("closed client must not sync")

        with self.assertRaises(SyncFailed):
            sync_application(
                {"client_id": ADA_TARGET},
                session=SimpleNamespace(current_user=lambda: ADA_ADMIN),
                access=SimpleNamespace(can_manage_application=lambda u, c: True),
                store=SyncStore(),
                keycloak=keycloak,
                check_redirect=lambda uri: uri,
            )
        self.assertFalse(keycloak.new_session(ADA_TARGET))

        # Only the selected target closed; the sibling app and Bora's app remain open.
        self.assertEqual(table.apps["app-2"]["disabled"], 0)
        self.assertEqual(table.apps["app-3"]["disabled"], 0)
        self.assertTrue(keycloak.new_session(ADA_OTHER))
        self.assertTrue(keycloak.refresh(ADA_OTHER))
        self.assertTrue(keycloak.new_session(BORA_APP))
        self.assertEqual(keycloak.updates, ["kc-ada-1"])

        # Reloading the panel shows the closed app as Kapalı without an active radio choice.
        _, after, html_after = render_page(table, ADA_ADMIN)
        apps_by_id = {a["client_id"]: a for a in after.organizations[0]["applications"]}
        self.assertTrue(apps_by_id[ADA_TARGET]["disabled"])
        self.assertFalse(apps_by_id[ADA_OTHER]["disabled"])
        self.assertNotIn(f'value="{ADA_TARGET}"', html_after)
        self.assertIn(f'value="{ADA_OTHER}"', html_after)
        self.assertIn("Kapalı", html_after)

    def test_id_p280_panel_b_foreign_organization_and_unauthorized_users_are_refused(self):
        table, keycloak = FakeTable(), FakeKeycloak()

        # Requesting another customer's organization on the panel is refused before any read.
        with self.assertRaises(PermissionError):
            render_page(table, ADA_ADMIN, form_dict={"organization": BORA})
        self.assertEqual(table.queried_list_orgs, [])

        # Another organization's admin cannot close Ada's application via the disable endpoint.
        page = load_page()
        with self.assertRaises(applications.PermissionDenied):
            post_disable_from_panel(page, table, keycloak, BORA_ADMIN, {"client_id": ADA_TARGET})
        fake_bora = FakeFrappe(table, BORA_ADMIN, method="POST")
        with (
            mock.patch.object(applications, "_frappe", fake_bora),
            mock.patch.object(client_sync, "_frappe", fake_bora),
            mock.patch.object(KeycloakClientAdmin, "from_frappe", return_value=keycloak),
        ):
            with self.assertRaises(PermissionError):
                applications.disable(cmd="idpass_cloud.applications.disable", client_id=ADA_TARGET)

        # Read-only member and invited developer (ID-207) cannot access or close the application.
        for non_admin in (ADA_VIEWER, ADA_DEV):
            with self.assertRaises(PermissionError):
                render_page(table, non_admin, form_dict={"organization": ADA})
            _, ctx, html = render_page(table, non_admin)
            self.assertEqual(ctx.organizations, [])
            self.assertNotIn(ADA_TARGET, html)
            with self.assertRaises(applications.PermissionDenied):
                post_disable_from_panel(page, table, keycloak, non_admin, {"client_id": ADA_TARGET})

        # Guest is refused on page load.
        with self.assertRaises(PermissionError):
            render_page(table, "Guest")

        self.assertEqual(table.queried_list_orgs, [])
        self.assertEqual(table.apps["app-1"]["disabled"], 0)
        self.assertTrue(keycloak.new_session(ADA_TARGET))
        self.assertEqual(keycloak.updates, [])

    def test_id_p280_panel_c_request_and_csrf_validation_are_enforced(self):
        table, keycloak = FakeTable(), FakeKeycloak()
        page = load_page()

        # Missing or forged CSRF token is refused without touching Keycloak or records.
        for bad_csrf in ("", None, "yanlis-csrf"):
            with self.assertRaises(applications.PermissionDenied):
                post_disable_from_panel(
                    page, table, keycloak, ADA_ADMIN, {"client_id": ADA_TARGET}, csrf=bad_csrf
                )

        # Page refuses empty session CSRF token, non-GET method, and disallowed query fields.
        with self.assertRaises(PermissionError):
            render_page(table, ADA_ADMIN, csrf_token="")
        with self.assertRaises(ValueError):
            render_page(table, ADA_ADMIN, method="POST")
        for bad_query in (
            {"user": BORA_ADMIN},
            {"client_id": ADA_TARGET},
            {"organization": "../gecersiz"},
        ):
            with self.assertRaises(ValueError):
                render_page(table, ADA_ADMIN, form_dict=bad_query)

        # Disable submission refuses extra fields and malformed client_id.
        for bad_body in (
            {},
            {"client_id": "gecersiz"},
            {"client_id": ADA_TARGET, "organization": ADA},
            "ham-metin",
        ):
            with self.assertRaises(applications.InvalidRequest):
                post_disable_from_panel(page, table, keycloak, ADA_ADMIN, bad_body)

        self.assertEqual(table.apps["app-1"]["disabled"], 0)
        self.assertEqual(keycloak.updates, [])

    def test_id_p280_panel_d_escapes_untrusted_names_and_fails_closed_on_leak(self):
        table = FakeTable()
        table.apps["app-1"]["application_name"] = '<img src=x onerror="alert(1)">'
        _, _, html = render_page(table, ADA_ADMIN)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;img src=x", html)

        # If a broken query leaks a foreign organization row, the page fails closed.
        page = load_page()

        class LeakyFrappe(FakeFrappe):
            def get_all(self, doctype, filters=None, pluck=None, fields=None, order_by=None):
                if doctype == console.APPLICATION_DOCTYPE:
                    return [{k: app[k] for k in fields} for app in self.table.apps.values()]
                return super().get_all(doctype, filters=filters, pluck=pluck, fields=fields)

        fake = LeakyFrappe(table, ADA_ADMIN)
        with mock.patch.object(page, "_frappe", fake):
            with self.assertRaises(ValueError):
                page.get_context(SimpleNamespace())

    def test_id_p280_panel_e_browser_script_posts_csrf_and_checks_server_result(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to execute the panel script")
        table = FakeTable()
        _, _, html = render_page(table, ADA_ADMIN)
        match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
        self.assertIsNotNone(match)
        script_source = match.group(1)

        driver = """
import vm from "node:vm";

const scriptSource = process.argv[1];
const targetId = process.argv[2];
const csrf = process.argv[3];

function runScenario(selectedValue, serverStatus, serverBody) {
  const calls = [];
  let reloaded = 0;
  let submitHandler = null;
  const button = { disabled: false };
  const errorBox = { textContent: "" };
  const form = {
    action: "/api/method/idpass_cloud.applications.disable",
    dataset: { csrf, listUrl: "/api/method/idpass_cloud.console.applications" },
    addEventListener(name, fn) { if (name === "submit") submitHandler = fn; },
    querySelector(sel) {
      if (sel === 'input[name="client_id"]:checked') {
        return selectedValue ? { value: selectedValue } : null;
      }
      if (sel === "button[type=submit]") return button;
      return null;
    },
  };
  const root = { dataset: { focusMode: "off" } };
  const document = {
    querySelector(sel) { return sel === ".idpass-disable" ? root : null; },
    getElementById(id) {
      if (id === "idpass-disable-form") return form;
      if (id === "idpass-disable-error") return errorBox;
      return null;
    },
    addEventListener() {},
  };
  const fetch = (url, opts) => {
    calls.push({
      url,
      method: opts.method,
      headers: opts.headers,
      body: opts.body ? opts.body.toString() : null,
    });
    if (opts.method === "GET") {
      return Promise.resolve({ ok: true, json: () => Promise.resolve({ message: {} }) });
    }
    return Promise.resolve({
      ok: serverStatus >= 200 && serverStatus < 300,
      json: () => Promise.resolve(serverBody),
    });
  };
  const context = {
    document,
    window: { location: { reload() { reloaded += 1; } } },
    fetch,
    URLSearchParams,
  };
  vm.runInNewContext(scriptSource, context);
  submitHandler({ preventDefault() {} });
  return new Promise((resolve) => setImmediate(() => setImmediate(() => resolve({
    calls, reloaded, error: errorBox.textContent, buttonDisabled: button.disabled,
  }))));
}

const unselected = await runScenario("", 200, {});
const failed = await runScenario(targetId, 403, {
  _server_messages: JSON.stringify([JSON.stringify({ message: "Bu uygulama için yetkiniz yok" })]),
});
const unconfirmed = await runScenario(targetId, 200, { message: { client_id: targetId, disabled: false } });
const ok = await runScenario(targetId, 200, { message: { client_id: targetId, disabled: true } });
process.stdout.write(JSON.stringify({ unselected, failed, unconfirmed, ok }));
"""
        out = subprocess.run(
            [node, "--input-type=module", "-e", driver, script_source, ADA_TARGET, CSRF],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        results = json.loads(out)

        self.assertEqual(results["unselected"]["calls"], [])
        self.assertEqual(results["unselected"]["reloaded"], 0)
        self.assertEqual(results["unselected"]["error"], "Kapatılacak uygulamayı seçin.")

        self.assertEqual(results["failed"]["reloaded"], 0)
        self.assertFalse(results["failed"]["buttonDisabled"])
        self.assertEqual(results["failed"]["error"], "Bu uygulama için yetkiniz yok")

        self.assertEqual(results["unconfirmed"]["reloaded"], 0)
        self.assertFalse(results["unconfirmed"]["buttonDisabled"])
        self.assertIn("kapatılamadı", results["unconfirmed"]["error"])

        self.assertEqual(results["ok"]["reloaded"], 1)
        self.assertEqual(results["ok"]["error"], "")
        self.assertEqual(
            results["ok"]["calls"],
            [
                {
                    "url": "/api/method/idpass_cloud.applications.disable",
                    "method": "POST",
                    "headers": {"Accept": "application/json", "X-Frappe-CSRF-Token": CSRF},
                    "body": f"client_id={ADA_TARGET}",
                },
                {
                    "url": "/api/method/idpass_cloud.console.applications",
                    "method": "GET",
                    "headers": {"Accept": "application/json"},
                    "body": None,
                },
            ],
        )


if __name__ == "__main__":
    unittest.main()
