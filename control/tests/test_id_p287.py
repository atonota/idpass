"""ID-P287 (IP-U07): one order, one Stripe charge, one right, and the panel record matches Stripe.

The paid invoice keeps Stripe's payment id (pi_). reconcile_payment() compares the invoice with the
charge and the balance transaction that Stripe reports for that payment. A repeated notification
writes no second charge. Test keys and made-up data only.
"""

import json
import unittest
import urllib.parse

from control.idpass_cloud import payments
from control.tests import test_id_p350 as base


def view(invoice, *, amount=7200, currency="usd", paid=True, txn_amount=None, refunded=0):
    """What Stripe answers for the payment with its charge and balance transaction expanded."""
    return {
        "id": "pi_test_1", "object": "payment_intent", "livemode": False, "status": "succeeded",
        "amount_received": amount, "currency": currency,
        "latest_charge": {
            "id": "ch_test_1", "object": "charge", "amount": amount, "currency": currency, "paid": paid,
            "amount_refunded": refunded, "livemode": False,
            "balance_transaction": {"id": "txn_test_1", "object": "balance_transaction", "type": "charge",
                                    "amount": amount if txn_amount is None else txn_amount, "currency": currency,
                                    "fee": 239, "net": amount - 239},
        },
    }


def paid():
    invoices, entitlements, row = base.paid_invoice()
    base.deliver(base.event(row), invoices, entitlements)
    return invoices, entitlements, invoices.rows[row["name"]]


class PaymentIdTest(unittest.TestCase):
    def test_paid_invoice_keeps_the_stripe_payment_id(self):
        _, _, invoice = paid()
        self.assertEqual(invoice["payment_intent"], "pi_test_1")
        self.assertEqual(invoice["price_version"], "2026-12")
        self.assertEqual(invoice["refunded_cents"], 0)


class ReconcileTest(unittest.TestCase):
    def test_matching_charge_and_balance_transaction(self):
        _, _, invoice = paid()
        self.assertEqual(payments.reconcile_payment(invoice, view(invoice)), {
            "status": "match", "invoice": invoice["name"], "payment_intent": "pi_test_1", "charge": "ch_test_1",
            "balance_transaction": "txn_test_1", "amount": 7200, "currency": "USD", "refunded": 0, "problems": [],
        })

    def test_differences_are_listed(self):
        _, _, invoice = paid()
        cases = {
            "amount": view(invoice, amount=5000),
            "currency": view(invoice, currency="eur"),
            "unpaid": view(invoice, paid=False),
            "balance": view(invoice, txn_amount=100),
        }
        for name, answer in cases.items():
            with self.subTest(name):
                result = payments.reconcile_payment(invoice, answer)
                self.assertEqual(result["status"], "mismatch")
                self.assertTrue(result["problems"])
        other = view(invoice)
        other["id"] = "pi_test_other"
        self.assertIn("payment-intent", payments.reconcile_payment(invoice, other)["problems"])

    def test_adapter_reads_the_payment_with_its_charge(self):
        stripe = base.Stripe()
        stripe.answer = view({})
        answer = base.provider(stripe).payment_view("pi_test_1")
        self.assertEqual(answer["latest_charge"]["balance_transaction"]["id"], "txn_test_1")
        (call,) = stripe.calls
        self.assertEqual(call["method"], "GET")
        parts = urllib.parse.urlsplit(call["url"])
        self.assertEqual(parts.path, "/v1/payment_intents/pi_test_1")
        self.assertEqual(urllib.parse.parse_qs(parts.query), {"expand[]": ["latest_charge.balance_transaction"]})
        with self.assertRaises(payments.CheckoutUnavailable):
            base.provider(stripe).payment_view("../charges")
        stripe.answer = {**view({}), "livemode": True}
        with self.assertRaises(payments.CheckoutUnavailable):
            base.provider(stripe).payment_view("pi_test_1")


class ResendTest(unittest.TestCase):
    def test_resent_event_writes_no_second_charge_or_right(self):
        invoices, entitlements, invoice = paid()
        before = (json.dumps(invoices.rows, sort_keys=True), dict(entitlements.rows))
        again = base.deliver(base.event(invoice), invoices, entitlements)
        self.assertEqual(again, {"status": "duplicate"})
        self.assertEqual((json.dumps(invoices.rows, sort_keys=True), dict(entitlements.rows)), before)


if __name__ == "__main__":
    unittest.main()
