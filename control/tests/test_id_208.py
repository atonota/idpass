"""ID-208: the manager sees the verified 49 dollar total. An expired quote closes confirmation."""

import hashlib
import hmac
import json
import pathlib
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from control.idpass_cloud.plan import (  # noqa: E402
    HmacQuoteVerifier,
    FrappeQuoteStore,
    InvalidRequest,
    NotSignedIn,
    PermissionDenied,
    QuoteUnavailable,
    canonical_quote,
    monthly_quote,
)

KEY = b"k" * 32  # Test key only.
MANAGER = "yonetici@ada.example"
ADA = "ORG-ADA"
BORA = "ORG-BORA"
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)


def signed(**changes):
    record = {
        "quote_id": "Q-2026-12-001",
        "organization": ADA,
        "currency": "USD",
        "usage_cents": 3000,
        "branding_cents": 1900,
        "connection_cents": 0,
        "total_cents": 4900,
        "issued_at": "2026-12-23T09:00:00+00:00",
        "expires_at": "2026-12-23T11:00:00+00:00",
    }
    record.update(changes)
    record["signature"] = hmac.new(KEY, canonical_quote(record), hashlib.sha256).hexdigest()
    return record


class Session:
    def __init__(self, user=MANAGER):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def __init__(self, members=None, billing=None):
        self.members = members if members is not None else {MANAGER: [ADA]}
        self.billing = billing if billing is not None else {(MANAGER, ADA)}

    def member_organizations(self, user):
        return list(self.members.get(user, []))

    def can_view_billing(self, user, organization):
        return (user, organization) in self.billing


class Store:
    def __init__(self, record=None):
        self.records = {ADA: record if record is not None else signed(), BORA: signed(organization=BORA)}
        self.read = []

    def latest_quote(self, organization):
        self.read.append(organization)
        return self.records.get(organization)


def run(body=None, store=None, session=None, access=None, clock=lambda: NOW, verifier=None):
    return monthly_quote(
        body if body is not None else {}, session=session or Session(), access=access or Access(),
        store=store or Store(), verifier=verifier or HmacQuoteVerifier(KEY), clock=clock,
    )


class Id208Test(unittest.TestCase):
    def test_validity_starts_at_issue_time(self):
        future = run(store=Store(signed(issued_at="2026-12-23T10:00:01Z")))
        self.assertFalse(future["can_confirm"])
        self.assertNotIn("total", future)
        self.assertTrue(run(store=Store(signed(issued_at=NOW.isoformat())))["can_confirm"])

    def test_latest_quote_compares_instants_not_local_hours(self):
        class Site:
            def get_all(self, *args, **kwargs):
                return [signed(quote_id="early", issued_at="2026-12-23T11:00:00+03:00"),
                        signed(quote_id="later", issued_at="2026-12-23T09:00:00Z")]

        result = run(store=FrappeQuoteStore(Site()))
        self.assertEqual(result["quote_id"], "later")

    def test_id_208_a_30_usage_and_19_branding(self):
        result = run()
        self.assertEqual(result["status"], "valid")
        self.assertTrue(result["can_confirm"])
        self.assertEqual(result["currency"], "USD")
        self.assertEqual(result["total"], "49.00")
        self.assertEqual(result["lines"], [
            {"kind": "usage", "amount": "30.00"},
            {"kind": "branding", "amount": "19.00"},
            {"kind": "connections", "amount": "0.00"},
        ])

    def test_id_208_b_expired_quote(self):
        result = run(clock=lambda: datetime(2026, 12, 23, 11, 0, tzinfo=timezone.utc))
        self.assertEqual(result["status"], "expired")
        self.assertFalse(result["can_confirm"])
        self.assertIn("Güncel teklif isteyin", result["message"])
        # An old quote shows no amounts at all.
        text = json.dumps(result)
        for hidden in ("49", "30.00", "19.00", "total", "lines"):
            self.assertNotIn(hidden, text)

    def test_changed_price_breaks_the_signature(self):
        record = signed()
        record["branding_cents"] = 900
        record["total_cents"] = 3900
        with self.assertRaises(QuoteUnavailable):
            run(store=Store(record))

    def test_total_must_equal_the_lines(self):
        with self.assertRaises(QuoteUnavailable):
            run(store=Store(signed(total_cents=5900)))

    def test_bad_amounts_are_refused(self):
        for bad in [{"usage_cents": 30.0, "total_cents": 4900}, {"usage_cents": True}, {"usage_cents": -100},
                    {"usage_cents": "3000"}, {"currency": "EUR"}, {"organization": BORA},
                    {"expires_at": "2026-12-23T11:00:00"}, {"expires_at": "2026-12-23T08:00:00+00:00"}]:
            with self.assertRaises(QuoteUnavailable):
                run(store=Store(signed(**bad)))

    def test_wrong_key_or_missing_signature_is_refused(self):
        with self.assertRaises(QuoteUnavailable):
            run(verifier=HmacQuoteVerifier(b"x" * 32))
        record = signed()
        del record["signature"]
        with self.assertRaises(QuoteUnavailable):
            run(store=Store(record))
        with self.assertRaises(ValueError):
            HmacQuoteVerifier(b"short")

    def test_price_cannot_come_from_request(self):
        for body in [{"total_cents": 100}, {"usage_cents": 0}, {"organization": ADA, "quote": {}}, "ORG-ADA"]:
            with self.assertRaises(InvalidRequest):
                run(body)

    def test_other_organization_quote_is_never_read(self):
        store = Store()
        with self.assertRaises(PermissionDenied):
            run({"organization": BORA}, store=store)
        self.assertEqual(store.read, [])

    def test_member_without_billing_right_is_refused(self):
        store = Store()
        with self.assertRaises(PermissionDenied):
            run(store=store, access=Access(billing=set()))
        self.assertEqual(store.read, [])

    def test_no_quote_asks_for_a_new_one(self):
        store = Store()
        store.records[ADA] = None
        result = run(store=store)
        self.assertEqual(result["status"], "missing")
        self.assertFalse(result["can_confirm"])

    def test_guest_is_rejected(self):
        for user in ["Guest", "", None]:
            with self.assertRaises(NotSignedIn):
                run(session=Session(user))


if __name__ == "__main__":
    unittest.main()
