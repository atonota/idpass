"""ID-P292 (IP-U12): a Stripe test refund is kept once in the panel.

Stripe's signed refund notice adds one refund row and lowers the paid balance once. A repeated or
updated notice for the same refund changes nothing. A refund that matches no paid invoice is logged.
Test keys and made-up data only.
"""

import json
import unittest
from datetime import timedelta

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


if __name__ == "__main__":
    unittest.main()
