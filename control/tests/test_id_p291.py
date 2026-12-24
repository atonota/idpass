"""ID-P291 (IP-U11): the account owner cancels an add-on in the panel.

The add-on stays open until the end of the paid period and closes exactly then.
The next invoice carries no charge for it. Only isolated trial data is used.
"""

import importlib.util
import json
import pathlib
import sys
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

ROOT = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-cancel"
SPEC = importlib.util.spec_from_file_location("idpass_cancel_page", ROOT / "index.py")
page = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(page)

OWNER = "sahip@deneme.example"
MEMBER = "uye@deneme.example"
ACCOUNT = "ORG-DENEME"
OTHER = "ORG-BASKA"
# The December period ends at midnight in Istanbul. That is 21:00 UTC on 31 December 2026.
PERIOD_END = datetime(2026, 12, 31, 21, 0, tzinfo=UTC)
PANEL_TIME = datetime(2026, 12, 15, 9, 0, tzinfo=UTC)


class Session:
    def __init__(self, user):
        self.user = user

    def current_user(self):
        return self.user


class Owners:
    """Only the owner of ORG-DENEME may cancel. The member is in the account but is not its owner."""

    def owned_organizations(self, user):
        return [ACCOUNT] if user == OWNER else []


class Subscriptions:
    def __init__(self, period_end=PERIOD_END):
        self.rows = {
            ACCOUNT: {
                "organization": ACCOUNT,
                "period_end": period_end,
                "addons": {"branding": {"monthly": 25_000}, "support": {"monthly": 10_000}},
            },
            OTHER: {
                "organization": OTHER,
                "period_end": period_end,
                "addons": {"branding": {"monthly": 25_000}},
            },
        }
        self.writes = []

    def read(self, organization):
        row = self.rows.get(organization)
        if row is None:
            return None
        return {**row, "addons": {k: dict(v) for k, v in row["addons"].items()}}

    # One atomic step. It sets the end only on an add-on that has none yet.
    def schedule_cancel(self, organization, addon, cancel_at):
        self.writes.append((organization, addon, cancel_at))
        line = self.rows[organization]["addons"].get(addon)
        if line is None or line.get("cancel_at") is not None:
            return False
        line["cancel_at"] = cancel_at
        return True


def run(user, subscriptions, body, *, at=PANEL_TIME):
    return page.cancel_addon(
        body, session=Session(user), owners=Owners(), subscriptions=subscriptions, clock=lambda: at
    )


def view(user, subscriptions, body=None, *, at=PANEL_TIME):
    return page.cancel_page(
        body or {}, session=Session(user), owners=Owners(), subscriptions=subscriptions, clock=lambda: at
    )


def line(result, name):
    return next(item for item in result["addons"] if item["name"] == name)


class OwnerCancelsAddon(unittest.TestCase):
    def test_owner_cancel_closes_right_at_period_end_and_next_invoice_drops_it(self):
        store = Subscriptions()
        before = view(OWNER, store)
        self.assertTrue(line(before, "branding")["can_cancel"])
        self.assertEqual(before["next_total"], 35_000)

        result = run(OWNER, store, {"organization": ACCOUNT, "addon": "branding"})
        self.assertEqual(result["cancel_at"], PERIOD_END)
        self.assertTrue(result["created"])

        # One second before midnight in Istanbul the add-on is still open.
        last = view(OWNER, store, at=PERIOD_END - timedelta(seconds=1))
        self.assertTrue(line(last, "branding")["active"])
        self.assertFalse(line(last, "branding")["can_cancel"])
        self.assertEqual(line(last, "branding")["cancel_at"], PERIOD_END)
        # At the end it closes. The next invoice carries only the support add-on.
        closed = view(OWNER, store, at=PERIOD_END)
        self.assertFalse(line(closed, "branding")["active"])
        self.assertTrue(line(closed, "support")["active"])
        self.assertEqual(line(closed, "branding")["next_charge"], 0)
        self.assertEqual(closed["next_total"], 10_000)

        # Asking again never moves the saved end.
        again = run(OWNER, store, {"organization": ACCOUNT, "addon": "branding"},
                    at=PANEL_TIME + timedelta(days=1))
        self.assertFalse(again["created"])
        self.assertEqual(again["cancel_at"], PERIOD_END)
        self.assertEqual(store.writes, [(ACCOUNT, "branding", PERIOD_END)])


class OnlyOwnerMayCancel(unittest.TestCase):
    def test_member_and_other_account_are_refused_and_invoice_keeps_the_line(self):
        store = Subscriptions()
        with self.assertRaises(page.PermissionDenied):
            run(MEMBER, store, {"organization": ACCOUNT, "addon": "branding"})
        with self.assertRaises(page.PermissionDenied):
            view(MEMBER, store, {"organization": ACCOUNT})
        with self.assertRaises(page.PermissionDenied):
            run(OWNER, store, {"organization": OTHER, "addon": "branding"})
        self.assertEqual(store.writes, [])

        later = view(OWNER, store, at=PERIOD_END)
        self.assertTrue(line(later, "branding")["active"])
        self.assertEqual(line(later, "branding")["next_charge"], 25_000)
        self.assertEqual(store.rows[OTHER]["addons"]["branding"].get("cancel_at"), None)

    def test_guest_ended_period_and_bad_input_write_nothing(self):
        store = Subscriptions()
        with self.assertRaises(page.NotSignedIn):
            run("Guest", store, {"organization": ACCOUNT, "addon": "branding"})
        with self.assertRaises(page.InvalidRequest):
            run(OWNER, store, {"organization": ACCOUNT, "addon": "__proto__"})
        with self.assertRaises(page.InvalidRequest):
            run(OWNER, store, {"organization": ACCOUNT, "addon": "branding", "cancel_at": "2030-01-01"})
        with self.assertRaises(page.NotFound):
            run(OWNER, store, {"organization": ACCOUNT, "addon": "yok"})
        # A period that has already ended must be renewed first.
        with self.assertRaises(page.CancelError):
            run(OWNER, store, {"organization": ACCOUNT, "addon": "branding"}, at=PERIOD_END)
        self.assertEqual(store.writes, [])


class FrappeWiring(unittest.TestCase):
    """The page route reads GET and handles POST. Frappe itself checks the CSRF token of a POST."""

    def fake(self, user, method, form):
        class Thrown(Exception):
            pass

        def throw(message, kind):
            raise Thrown(message, kind)

        rows = {}

        def get_all(doctype, filters, **kwargs):
            if doctype == "Idpass Organization":
                return [ACCOUNT] if filters == {"owner_user": OWNER} else []
            self.assertEqual(doctype, "Idpass Addon Subscription")
            return [key for key, row in rows.items() if row["organization"] == filters["organization"]]

        def get_value(doctype, key, fields, *, for_update=False, as_dict=False):
            if method == "POST":
                self.assertTrue(for_update)
            if doctype == "Idpass Organization":
                return OWNER if key == ACCOUNT else None
            if doctype == "Idpass Organization Member":
                return "member-1" if key == {"user": OWNER, "organization": ACCOUNT, "role": "Admin"} else None
            self.assertEqual(doctype, "Idpass Addon Subscription")
            self.assertTrue(as_dict)
            return {field: rows[key].get(field) for field in fields}

        def set_value(doctype, key, values):
            self.assertEqual(doctype, "Idpass Addon Subscription")
            self.assertEqual(method, "POST")
            rows[key].update(values)

        return SimpleNamespace(
            session=SimpleNamespace(user=user),
            request=SimpleNamespace(method=method),
            form_dict=form,
            get_all=get_all,
            has_permission=lambda *args, **kwargs: user == OWNER,
            db=SimpleNamespace(get_value=get_value, set_value=set_value),
            rows=rows,
            PermissionError="PermissionError",
            ValidationError="ValidationError",
            throw=throw,
            Thrown=Thrown,
            sessions=SimpleNamespace(get_csrf_token=lambda: "deneme-csrf"),
        )

    def test_member_post_is_refused_and_owner_without_record_sees_no_addon(self):
        member = self.fake(MEMBER, "POST", {"organization": ACCOUNT, "addon": "branding"})
        with self.assertRaises(member.Thrown) as caught:
            page.get_context(SimpleNamespace(), frappe_module=member)
        self.assertEqual(caught.exception.args[1], "PermissionError")

        owner = self.fake(OWNER, "GET", {})
        context = page.get_context(SimpleNamespace(), frappe_module=owner)
        self.assertEqual(context.cancel["addons"], [])
        self.assertEqual(context.csrf_token, "deneme-csrf")

    def test_expired_row_does_not_hide_new_term_and_template_formats_dates(self):
        import jinja2
        f = self.fake(OWNER, "GET", {})
        item = {"organization": ACCOUNT, "addon": "branding", "monthly": 400,
                "period_end": "2099-01-01T00:00:00+00:00", "cancel_at": ""}
        f.rows.update(old={**item, "period_end": "2000-01-01T00:00:00+00:00"}, current=item)
        context = page.get_context(SimpleNamespace(), f)
        self.assertEqual(context.cancel["next_total"], 400)
        env = jinja2.Environment(loader=jinja2.DictLoader({
            "templates/web.html": "{% block page_content %}{% endblock %}",
            "index.html": (ROOT / "index.html").read_text(),
        }))
        f.utils = SimpleNamespace(format_datetime=lambda value, fmt: str(value.year))
        html = env.get_template("index.html").render(**vars(context), frappe=f, _=str)
        self.assertIn("2099", html)
        self.assertNotIn("2000", html)


    def test_owner_cancels_existing_addon_once_and_only_for_the_displayed_period(self):
        end = datetime(2099, 1, 1, tzinfo=UTC)
        form = {"organization": ACCOUNT, "addon": "branding", "period_end": end.isoformat()}
        f = self.fake(OWNER, "POST", form)
        f.rows["item"] = {"organization": ACCOUNT, "addon": "branding", "monthly": 400,
                          "period_end": end.isoformat(), "cancel_at": ""}
        f.rows["foreign"] = {**f.rows["item"], "organization": OTHER}
        first = page.get_context(SimpleNamespace(), f)
        self.assertTrue(first.cancelled["created"])
        self.assertEqual(first.cancel["next_total"], 0)
        self.assertEqual(f.rows["item"]["cancel_at"], end.isoformat())
        self.assertEqual(f.rows["item"]["cancelled_by"], OWNER)
        self.assertFalse(f.rows["foreign"]["cancel_at"])
        self.assertFalse(page.get_context(SimpleNamespace(), f).cancelled["created"])
        f.rows["item"].update(period_end="2099-02-01T00:00:00+00:00", cancel_at="")
        with self.assertRaises(f.Thrown):
            page.get_context(SimpleNamespace(), f)
        self.assertFalse(f.rows["item"]["cancel_at"])

    def test_owner_without_permission_cannot_cancel(self):
        f = self.fake(OWNER, "POST", {"organization": ACCOUNT, "addon": "branding"})
        f.has_permission = lambda *args, **kwargs: False
        with self.assertRaises(f.Thrown) as caught:
            page.get_context(SimpleNamespace(), f)
        self.assertEqual(caught.exception.args[1], "PermissionError")

    def test_schema_limits_creation_to_managers(self):
        name = "idpass_addon_subscription"
        schema = json.loads((ROOT.parents[1] / "idpass_cloud/doctype" / name / (name + ".json")).read_text())
        self.assertEqual(schema["permissions"], [{"role": "System Manager", "read": 1, "create": 1}])
        fields = {field["fieldname"]: field for field in schema["fields"]}
        self.assertEqual(fields["organization"]["options"], "Idpass Organization")
        for field in ("cancel_at", "cancelled_by"):
            self.assertEqual(fields[field]["read_only"], 1)


if __name__ == "__main__":
    unittest.main()
