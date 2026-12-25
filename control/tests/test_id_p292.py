"""ID-P292 (IP-U12): a Stripe test refund is kept once in the panel.

Stripe's signed refund notice adds one refund row and lowers the paid balance once. A repeated or
updated notice for the same refund changes nothing. A refund that matches no paid invoice is logged.
Test keys and made-up data only.
"""

import json
import unittest
from datetime import UTC, datetime, timedelta

from control.idpass_cloud import payments
from control.tests import test_id_p350 as base


class Refunds:
    """One row per Stripe refund id, like the Frappe primary key."""

    def __init__(self):
        self.rows = {}

    def record_once(self, row):
        if row["name"] in self.rows:
            return {"created": False, "refund": dict(self.rows[row["name"]])}
        self.rows[row["name"]] = dict(row)
        return {"created": True, "refund": dict(row)}

    def for_invoice(self, invoice):
        return [dict(row) for row in self.rows.values() if row["invoice"] == invoice]


def refund_event(*, refund_id="re_test_1", amount=7200, status="succeeded", kind="refund.created",
                 event_id="evt_test_r1", payment_intent="pi_test_1", livemode=False):
    refund = {"id": refund_id, "object": "refund", "amount": amount, "currency": "usd", "status": status,
              "payment_intent": payment_intent, "charge": "ch_test_1"}
    return json.dumps({"id": event_id, "object": "event", "type": kind, "livemode": livemode,
                       "data": {"object": refund}}).encode()


def paid():
    invoices, entitlements, row = base.paid_invoice()
    base.deliver(base.event(row), invoices, entitlements)
    return invoices, entitlements, invoices.rows[row["name"]]


def send(raw, invoices, refunds, *, log=None, at=base.NOW + timedelta(hours=2)):
    return base.deliver(raw, invoices, base.Entitlements(), refunds=refunds, log=log, at=at)


class RefundTest(unittest.TestCase):
    def test_refund_is_kept_once(self):
        invoices, _, invoice = paid()
        refunds = Refunds()
        self.assertEqual(send(refund_event(), invoices, refunds), {"status": "refunded"})
        self.assertEqual(send(refund_event(), invoices, refunds), {"status": "duplicate"})
        # Stripe also sends refund.updated for the same refund.
        self.assertEqual(send(refund_event(kind="refund.updated", event_id="evt_test_r2"), invoices, refunds),
                         {"status": "duplicate"})
        (row,) = refunds.rows.values()
        self.assertEqual((row["name"], row["invoice"], row["amount_cents"], row["currency"]),
                         ("re_test_1", invoice["name"], 7200, "USD"))
        self.assertEqual(row["charge"], "ch_test_1")
        self.assertEqual(invoices.rows[invoice["name"]]["refunded_cents"], 7200)

    def test_partial_refunds_add_up_and_never_pass_the_payment(self):
        invoices, _, invoice = paid()
        refunds = Refunds()
        send(refund_event(refund_id="re_test_a", amount=1900), invoices, refunds)
        send(refund_event(refund_id="re_test_b", amount=4900, event_id="evt_test_r3"), invoices, refunds)
        self.assertEqual(invoices.rows[invoice["name"]]["refunded_cents"], 6800)
        logged = []
        answer = send(refund_event(refund_id="re_test_c", amount=1000, event_id="evt_test_r4"), invoices, refunds,
                      log=lambda reason, details: logged.append((reason, details["refund"])))
        self.assertEqual(answer, {"status": "kept", "reason": "refund-too-large"})
        self.assertEqual(logged, [("refund-too-large", "re_test_c")])
        self.assertEqual(invoices.rows[invoice["name"]]["refunded_cents"], 6800)

    def test_pending_unknown_and_live_refunds_change_nothing(self):
        invoices, _, invoice = paid()
        refunds = Refunds()
        self.assertEqual(send(refund_event(status="pending"), invoices, refunds), {"status": "ignored"})
        logged = []
        self.assertEqual(send(refund_event(payment_intent="pi_test_unknown"), invoices, refunds,
                              log=lambda reason, details: logged.append(reason)),
                         {"status": "kept", "reason": "unknown-payment"})
        self.assertEqual(logged, ["unknown-payment"])
        self.assertEqual(send(refund_event(livemode=True), invoices, refunds),
                         {"status": "rejected", "reason": "live-event"})
        self.assertEqual(refunds.rows, {})
        self.assertEqual(invoices.rows[invoice["name"]]["refunded_cents"], 0)

    def test_refund_notice_without_a_refund_store_asks_for_a_retry(self):
        invoices, _, _ = paid()
        raw = refund_event()
        code, body = payments.handle_webhook(raw, base.stripe_header(raw), secret=base.HOOK_SECRET, invoices=invoices,
                                             entitlements=base.Entitlements(), clock=lambda: base.NOW)
        self.assertEqual((code, body), (503, {"status": "retry"}))


REFUNDED_AT = base.NOW + timedelta(hours=2)


def ends(entitlements):
    return sorted(row["period_end"] for row in entitlements.rows.values())


class FullRefundClosesAddonsTest(unittest.TestCase):
    """A full refund ends the add-ons its invoice opened at the refund moment. A partial refund does not."""

    def test_full_refund_ends_the_add_ons_at_the_refund_moment(self):
        invoices, entitlements, _ = paid()
        refunds = Refunds()
        answer = base.deliver(refund_event(), invoices, entitlements, refunds=refunds, at=REFUNDED_AT)
        self.assertEqual(answer, {"status": "refunded"})
        self.assertEqual(ends(entitlements), [REFUNDED_AT.isoformat()] * 2)

    def test_partial_refund_keeps_the_add_ons_until_the_rest_is_refunded(self):
        invoices, entitlements, invoice = paid()
        refunds = Refunds()
        base.deliver(refund_event(refund_id="re_test_a", amount=1900), invoices, entitlements, refunds=refunds,
                     at=REFUNDED_AT)
        self.assertEqual(ends(entitlements), [invoice["period_end"]] * 2)
        later = REFUNDED_AT + timedelta(hours=1)
        base.deliver(refund_event(refund_id="re_test_b", amount=5300, event_id="evt_test_r5"), invoices, entitlements,
                     refunds=refunds, at=later)
        self.assertEqual(ends(entitlements), [later.isoformat()] * 2)

    def test_repeated_full_refund_notice_closes_what_is_still_open(self):
        invoices, entitlements, invoice = paid()
        refunds = Refunds()
        # The refund was kept before this rule existed. The add-ons stayed open.
        send(refund_event(), invoices, refunds, at=REFUNDED_AT)
        self.assertEqual(ends(entitlements), [invoice["period_end"]] * 2)
        later = REFUNDED_AT + timedelta(hours=1)
        answer = base.deliver(refund_event(kind="refund.updated", event_id="evt_test_r2"), invoices, entitlements,
                              refunds=refunds, at=later)
        self.assertEqual(answer, {"status": "duplicate"})
        self.assertEqual(ends(entitlements), [later.isoformat()] * 2)
        self.assertEqual(len(refunds.rows), 1)
        self.assertEqual(invoices.rows[invoice["name"]]["refunded_cents"], 7200)

    def test_concurrent_partial_refunds_close_the_rights_from_the_locked_invoice(self):
        invoices, entitlements, invoice = paid()
        refunds = Refunds()
        base.deliver(refund_event(refund_id="re_test_a", amount=1900), invoices, entitlements, refunds=refunds,
                     at=REFUNDED_AT)

        class Snapshot(Refunds):
            """The second request read the refund rows before the first one committed."""

            def for_invoice(self, invoice_name):
                return [row for row in super().for_invoice(invoice_name) if row["name"] != "re_test_a"]

        stale = Snapshot()
        stale.rows = refunds.rows
        later = REFUNDED_AT + timedelta(hours=1)
        answer = base.deliver(refund_event(refund_id="re_test_b", amount=5300, event_id="evt_test_r6"), invoices,
                              entitlements, refunds=stale, at=later)
        self.assertEqual(answer, {"status": "refunded"})
        self.assertEqual(invoices.rows[invoice["name"]]["refunded_cents"], 7200)
        self.assertEqual(ends(entitlements), [later.isoformat()] * 2)

    def test_failed_close_asks_for_a_retry(self):
        invoices, _, _ = paid()

        class Broken(base.Entitlements):
            def close_for_invoice(self, invoice, now):
                raise OSError("database busy")

        raw = refund_event()
        code, body = payments.handle_webhook(raw, base.stripe_header(raw, at=REFUNDED_AT), secret=base.HOOK_SECRET,
                                             invoices=invoices, entitlements=Broken(), clock=lambda: REFUNDED_AT,
                                             refunds=Refunds())
        # Frappe rolls the refund row back on a non-200 answer. Stripe sends the notice again.
        self.assertEqual((code, body), (503, {"status": "retry"}))


class FrappeRefundCloseTest(unittest.TestCase):
    """The Frappe store ends only the open add-ons of the refunded invoice. The cancel page still opens."""

    def setUp(self):
        self.f = base.site("Guest")
        self.store = payments.FrappeEntitlements(self.f)
        # The cancel page drops periods that ended on the real clock, so these moments follow it.
        self.now = datetime.now(UTC).replace(microsecond=0)
        self.end = (self.now + timedelta(days=31)).isoformat()
        self.invoice = {"name": payments.invoice_name(base.ORG, base.QUOTE), "organization": base.ORG,
                        "branding_cents": 1900, "connection_cents": 4900, "period_end": self.end}
        self.store.ensure(self.invoice)

    def rows(self):
        return self.f.db.rows[payments.ADDON_DOCTYPE]

    def cancel_page(self):
        self.f.session.user = base.OWNER
        return base.cancel.cancel_page({}, session=base.cancel.FrappeSessionUser(self.f),
                                       owners=base.cancel.FrappeOwners(self.f),
                                       subscriptions=base.cancel.FrappeSubscriptions(self.f, posting=False),
                                       clock=lambda: self.now + timedelta(seconds=1))

    def test_refund_ends_the_rights_and_is_not_a_customer_cancellation(self):
        other = {"organization": base.ORG, "addon": "support", "monthly": 900, "period_end": self.end,
                 "invoice": "baska-fatura", "entitlement_key": "baska-fatura-support"}
        self.rows()["hash-other"] = dict(other)
        closed = self.store.close_for_invoice(self.invoice["name"], self.now)
        self.assertEqual(sorted(closed), ["hash-1", "hash-2"])
        self.assertEqual({k: r["period_end"] for k, r in self.rows().items()},
                         {"hash-1": self.now.isoformat(), "hash-2": self.now.isoformat(), "hash-other": self.end})
        self.assertEqual(self.store.close_for_invoice(self.invoice["name"], self.now), [])
        del self.rows()["hash-other"]
        self.assertFalse(self.store.active_period(base.ORG, self.now))
        self.assertEqual(self.store.cancelled_addons(base.ORG), set())
        self.assertEqual(self.cancel_page()["addons"], [])

    def test_refund_after_a_scheduled_cancellation_keeps_the_cancel_page_working(self):
        for row in self.rows().values():
            if row["addon"] == "branding":
                row.update(cancel_at=self.end, cancelled_by=base.OWNER)
        self.store.close_for_invoice(self.invoice["name"], self.now)
        self.assertEqual(self.cancel_page()["addons"], [])
        self.assertEqual(self.store.cancelled_addons(base.ORG), {"branding"})


if __name__ == "__main__":
    unittest.main()
