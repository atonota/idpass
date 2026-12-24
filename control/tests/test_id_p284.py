"""ID-P284 (IP-U04): Frappe keeps the owner's paid usage approval with its moment and price version.

The price version is the signed server quote, checked by plan.py. Only the organization owner
can approve. The first approval of a quote is kept: a second click never moves its moment.
Test key and test data only. No Frappe site, no real customer, no charge and no payment.
"""

import hashlib
import hmac
import json
import pathlib
import sys
import unittest
from datetime import UTC, datetime
from types import SimpleNamespace

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from control.idpass_cloud import overage_consent as consent  # noqa: E402
from control.idpass_cloud import plan  # noqa: E402

KEY = b"k" * 32  # Test key only.
ORG = "ORG-DENEME"
OWNER = "sahip@deneme.example"
ADMIN = "yonetici@deneme.example"
STRANGER = "yabanci@deneme.example"
NOW = datetime(2026, 12, 24, 10, 0, 30, 123456, tzinfo=UTC)
DOCTYPE_DIR = REPO / "control/idpass_cloud/idpass_cloud/doctype/idpass_overage_consent"


def quote_record(quote_id="Q-P284-1", usage=200, branding=1900, connections=4900):
    record = {
        "quote_id": quote_id, "organization": ORG, "currency": "USD",
        "usage_cents": usage, "branding_cents": branding, "connection_cents": connections,
        "total_cents": usage + branding + connections,
        "issued_at": "2026-12-24T09:00:00+00:00", "expires_at": "2026-12-24T11:00:00+00:00",
    }
    record["signature"] = hmac.new(KEY, plan.canonical_quote(record), hashlib.sha256).hexdigest()
    return record


class Session:
    def __init__(self, user):
        self.user = user

    def current_user(self):
        return self.user


class Site:
    """Frappe data access only. Both the creator and the other member are admins."""

    def __init__(self, user, *, readable=True):
        self.session = SimpleNamespace(user=user)
        self.db = self
        self.readable = readable
        self.members = [
            {"organization": ORG, "user": person, "role": "Admin"} for person in (OWNER, ADMIN)
        ]

    def get_all(self, doctype, *, filters, pluck):
        assert doctype == "Idpass Organization Member"
        return [row[pluck] for row in self.members if filters.items() <= row.items()]

    def exists(self, doctype, filters):
        return bool(self.get_all(doctype, filters=filters, pluck="user"))

    def get_value(self, doctype, name, field):
        assert (doctype, name, field) == ("Idpass Organization", ORG, "owner_user")
        return OWNER

    def has_permission(self, doctype, *, ptype, doc, user):
        return (self.readable and doctype == "Idpass Organization" and ptype == "read"
                and doc == ORG and user == self.session.user)


class Quotes:
    def __init__(self, record):
        self.record = record

    def latest_quote(self, organization):
        return None if self.record is None else dict(self.record)


class MemoryStore:
    """Stands in for the Frappe table. One row per (organization, quote)."""

    def __init__(self):
        self.rows = {}
        self.writes = 0

    def save_once(self, row):
        key = (row["organization"], row["quote_id"])
        if key in self.rows:
            return {"created": False, "consent": dict(self.rows[key])}
        self.writes += 1
        self.rows[key] = dict(row)
        return {"created": True, "consent": dict(row)}


class BrokenStore:
    def save_once(self, row):
        raise OSError("database down")


def approve(body, *, user=OWNER, record=None, store=None, clock=lambda: NOW, site=None):
    return consent.record_overage_consent(
        body, session=Session(user), access=consent.FrappeOwnerAccess(site or Site(user)),
        quotes=Quotes(quote_record() if record is None else record),
        verifier=plan.HmacQuoteVerifier(KEY), store=store if store is not None else MemoryStore(),
        clock=clock,
    )


class OverageConsentTest(unittest.TestCase):
    def test_organization_schema_and_owner_permissions(self):
        def fields(name):
            path = DOCTYPE_DIR.parent / name / f"{name}.json"
            return {f["fieldname"]: f for f in json.loads(path.read_text(encoding="utf-8"))["fields"]}

        self.assertEqual(fields("idpass_organization_member")["role"]["options"], "Admin")
        self.assertEqual(fields("idpass_organization")["owner_user"]["options"], "User")
        missing = Site(OWNER)
        missing.members = []
        for site in (missing, Site(OWNER, readable=False), Site(ADMIN)):
            with self.assertRaises(consent.PermissionDenied):
                approve({"organization": ORG, "quote_id": "Q-P284-1", "total": "70.00"}, site=site)

    def test_repeated_approval_checks_stored_amount_and_currency(self):
        request = {"quote_id": "Q-P284-1", "total": "70.00"}
        for field, value in (("currency", "EUR"), ("total_cents", 7001)):
            with self.subTest(field=field):
                store = MemoryStore()
                approve(request, store=store)
                store.rows[(ORG, "Q-P284-1")][field] = value
                with self.assertRaises(consent.SaveFailed):
                    approve(request, store=store)
                self.assertEqual(store.writes, 1)

    def test_a_owner_approval_is_kept_with_moment_and_price_version(self):
        store = MemoryStore()
        result = approve({"quote_id": "Q-P284-1", "total": "70.00"}, store=store)
        self.assertEqual(result["status"], "recorded")
        self.assertEqual(result["quote_id"], "Q-P284-1")
        self.assertEqual(result["total"], "70.00")
        self.assertEqual(result["currency"], "USD")
        self.assertEqual(result["accepted_at"], "2026-12-24T10:00:30+00:00")
        self.assertEqual(store.rows[(ORG, "Q-P284-1")], {
            "organization": ORG, "quote_id": "Q-P284-1", "currency": "USD", "total_cents": 7000,
            "accepted_by": OWNER, "accepted_at": "2026-12-24T10:00:30+00:00",
        })

        # A second click later keeps the first moment. Nothing new is written.
        later = approve({"quote_id": "Q-P284-1", "total": "70.00"}, store=store,
                        clock=lambda: datetime(2026, 12, 24, 10, 30, tzinfo=UTC))
        self.assertEqual(later["status"], "already-recorded")
        self.assertEqual(later["accepted_at"], "2026-12-24T10:00:30+00:00")
        self.assertEqual(store.writes, 1)

    def test_b_admin_member_and_stranger_cannot_approve(self):
        store = MemoryStore()
        for user in (ADMIN, STRANGER):
            with self.assertRaisesRegex(consent.PermissionDenied, "kurum sahibi"):
                approve({"organization": ORG, "quote_id": "Q-P284-1", "total": "70.00"}, user=user,
                        store=store)
        with self.assertRaises(consent.NotSignedIn):
            approve({"quote_id": "Q-P284-1", "total": "70.00"}, user="Guest", store=store)
        self.assertEqual(store.rows, {})

    def test_c_an_old_price_or_another_amount_is_refused(self):
        store = MemoryStore()
        # The page showed an older quote. The server now has a newer price version.
        with self.assertRaisesRegex(consent.StalePrice, "güncel değil"):
            approve({"quote_id": "Q-P284-0", "total": "70.00"}, store=store)
        with self.assertRaisesRegex(consent.StalePrice, "güncel değil"):
            approve({"quote_id": "Q-P284-1", "total": "60.00"}, store=store)
        # An expired quote can not be approved.
        with self.assertRaisesRegex(consent.StalePrice, "güncel değil"):
            approve({"quote_id": "Q-P284-1", "total": "70.00"}, store=store,
                    clock=lambda: datetime(2026, 12, 24, 11, 0, tzinfo=UTC))
        # A quote whose signature is broken is never kept.
        broken = {**quote_record(), "total_cents": 9000, "usage_cents": 2200}
        with self.assertRaises(plan.QuoteUnavailable):
            approve({"quote_id": "Q-P284-1", "total": "90.00"}, record=broken, store=store)
        self.assertEqual(store.rows, {})

    def test_d_request_can_not_set_the_person_moment_or_price(self):
        for extra in ({"accepted_by": ADMIN}, {"accepted_at": "2026-01-01T00:00:00+00:00"},
                      {"total_cents": 1}):
            with self.assertRaisesRegex(consent.InvalidRequest, "izin verilmeyen"):
                approve({"quote_id": "Q-P284-1", "total": "70.00", **extra})
        for body in ({"total": "70.00"}, {"quote_id": "Q-P284-1"}, {"quote_id": "Q-P284-1", "total": 7000}):
            with self.assertRaises(consent.InvalidRequest):
                approve(body)

    def test_e_store_failure_is_reported(self):
        with self.assertRaisesRegex(consent.SaveFailed, "kaydedilemedi"):
            approve({"quote_id": "Q-P284-1", "total": "70.00"}, store=BrokenStore())

    def test_f_doctype_has_no_direct_write_for_customers(self):
        meta = json.loads((DOCTYPE_DIR / "idpass_overage_consent.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["name"], consent.CONSENT_DOCTYPE)
        fields = {field["fieldname"] for field in meta["fields"]}
        self.assertEqual(fields, {"organization", "quote_id", "currency", "total_cents", "accepted_by",
                                  "accepted_at"})
        for rule in meta["permissions"]:
            self.assertFalse(rule.get("write"), rule)
            self.assertFalse(rule.get("delete"), rule)
            if rule["role"] != "System Manager":
                self.assertEqual(rule.get("if_owner"), 1, rule)
        source = (DOCTYPE_DIR / "idpass_overage_consent.py").read_text(encoding="utf-8")
        self.assertIn("ManagedRecord", source)


if __name__ == "__main__":
    unittest.main()
