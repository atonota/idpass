"""ID-P255: the customer panel shows the free limit and the approval option. No charge without approval."""

import importlib.util
import pathlib
import sys
import types
import unittest
from datetime import UTC, datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

ROOT = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-usage"
SPEC = importlib.util.spec_from_file_location("idpass_usage_page", ROOT / "index.py")
page = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(page)


ADA_USER = "yonetici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
FIRST = datetime(2026, 11, 1, 9, 0, tzinfo=UTC)
BEFORE = FIRST - timedelta(days=1)
AFTER_30 = FIRST + timedelta(days=30)


class Session:
    def __init__(self, user=ADA_USER):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def member_organizations(self, user):
        return [ADA] if user == ADA_USER else []

    def can_read_usage(self, user, organization):
        return (user, organization) == (ADA_USER, ADA)


class Store:
    def __init__(self, used):
        self.used = used
        self.read = []

    def monthly_active_users(self, organization, month):
        self.read.append(organization)
        return self.used

    def free_user_limit(self, organization):
        self.read.append(organization)
        return 10000


class Grace:
    """Read only. Any write attempt fails the test."""

    def __init__(self, record=None):
        self.record = record
        self.read_for = []

    def read(self, organization):
        self.read_for.append(organization)
        return self.record

    def __getattr__(self, name):
        raise AssertionError(f"page must not call {name}")


def build(used, clock, record=None, body=None, user=ADA_USER):
    grace = Grace(record)
    store = Store(used)
    result = page.usage_page(
        body or {},
        session=Session(user),
        access=Access(),
        store=store,
        grace=grace,
        clock=lambda: clock,
    )
    return result, grace, store


class PanelTest(unittest.TestCase):
    def test_before_first_overage_shows_limit_without_option(self):
        result, grace, _ = build(9000, BEFORE)
        self.assertEqual(result["free_limit"], 10000)
        self.assertEqual(result["active_users"], 9000)
        self.assertEqual(result["status"], "within-limit")
        self.assertFalse(result["show_approval_option"])
        self.assertFalse(result["charge_allowed"])

    def test_first_overage_starts_free_period_and_shows_option(self):
        result, _, _ = build(10001, FIRST, {"first_overage_at": FIRST, "approved_at": None})
        self.assertEqual(result["status"], "grace")
        self.assertEqual(result["overage"], 1)
        self.assertEqual(result["grace_ends_at"], AFTER_30)
        self.assertTrue(result["show_approval_option"])
        self.assertFalse(result["charge_allowed"])

    def test_after_30_days_without_approval_no_charge(self):
        result, _, _ = build(12000, AFTER_30, {"first_overage_at": FIRST, "approved_at": None})
        self.assertEqual(result["status"], "approval-required")
        self.assertTrue(result["show_approval_option"])
        self.assertFalse(result["charge_allowed"])

    def test_after_30_days_without_any_record_no_charge(self):
        result, _, _ = build(12000, AFTER_30, None)
        self.assertEqual(result["status"], "approval-required")
        self.assertTrue(result["show_approval_option"])
        self.assertFalse(result["charge_allowed"])

    def test_old_or_future_approval_allows_no_charge(self):
        for approved in (FIRST - timedelta(seconds=1), AFTER_30 + timedelta(days=1)):
            result, _, _ = build(12000, AFTER_30, {"first_overage_at": FIRST, "approved_at": approved})
            self.assertEqual(result["status"], "approval-required")
            self.assertFalse(result["charge_allowed"])

    def test_explicit_approval_after_30_days_allows_charge(self):
        record = {"first_overage_at": FIRST, "approved_at": FIRST + timedelta(days=31)}
        result, _, _ = build(12000, AFTER_30 + timedelta(days=2), record)
        self.assertEqual(result["status"], "billable")
        self.assertTrue(result["charge_allowed"])
        self.assertFalse(result["show_approval_option"])

    def test_broken_record_allows_no_charge(self):
        for record in ({"first_overage_at": AFTER_30 + timedelta(days=1), "approved_at": None},
                       {"first_overage_at": "2026-11-01", "approved_at": None},
                       {"first_overage_at": FIRST, "approved_at": True}):
            result, _, _ = build(12000, AFTER_30, record)
            self.assertEqual(result["status"], "approval-required")
            self.assertFalse(result["charge_allowed"])

    def test_foreign_organization_is_refused_before_any_read(self):
        with self.assertRaises(page.PermissionDenied):
            _, grace, store = build(12000, AFTER_30, body={"organization": BORA})
        result, grace, store = build(12000, AFTER_30)
        self.assertEqual(set(grace.read_for) | set(store.read), {ADA})

    def test_client_cannot_send_approval_or_usage(self):
        for field in ("approved_at", "active_users", "free_limit", "charge"):
            with self.assertRaises(page.InvalidRequest):
                build(12000, AFTER_30, body={field: 1})

    def test_guest_is_refused(self):
        with self.assertRaises(page.NotSignedIn):
            build(12000, AFTER_30, user="Guest")


class FrappeEntryTest(unittest.TestCase):
    def test_get_context_uses_session_and_shows_option(self):
        class Db:
            def get_value(self, doctype, name, field):
                if doctype == "Idpass Monthly Usage":
                    return 10500
                return 10000

        fake = types.SimpleNamespace(
            session=types.SimpleNamespace(user=ADA_USER),
            form_dict={},
            db=Db(),
            get_all=lambda doctype, filters, pluck: [ADA] if filters == {"user": ADA_USER} else [],
            has_permission=lambda doctype, ptype, doc, user: doc == ADA,
            PermissionError=PermissionError,
            ValidationError=ValueError,
        )

        def throw(message, exc):
            raise exc(message)

        fake.throw = throw
        original = page._frappe
        page._frappe = fake
        try:
            context = types.SimpleNamespace()
            page.get_context(context)
            self.assertEqual(context.usage["free_limit"], 10000)
            self.assertTrue(context.usage["show_approval_option"])
            self.assertFalse(context.usage["charge_allowed"])
            self.assertEqual(context.no_cache, 1)
            fake.session.user = "Guest"
            with self.assertRaises(PermissionError):
                page.get_context(types.SimpleNamespace())
        finally:
            page._frappe = original

    def test_template_shows_limit_and_option(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("usage.free_limit", html)
        self.assertIn("usage.show_approval_option", html)
        self.assertNotIn("<script", html)


if __name__ == "__main__":
    unittest.main()
