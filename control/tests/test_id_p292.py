"""ID-P292 (IP-U12): a Stripe test refund is kept once in the panel.

Stripe's signed refund notice adds one refund row and lowers the paid balance once. A repeated or
updated notice for the same refund changes nothing. A refund that matches no paid invoice is logged.
Test keys and made-up data only.
"""

import importlib.util
import json
import unittest
from datetime import UTC, datetime, timedelta

from control.idpass_cloud import payments
from control.tests import test_id_p350 as base


class Refunds:
    """One row per Stripe refund id, like the Frappe primary key."""

    def __init__(self):
        self.rows = {}
        self.failures = {}

    def read(self, name):
        return dict(self.rows[name]) if name in self.rows else None

    def invoice_of_failure(self, name):
        return self.failures[name]["invoice"] if name in self.failures else None

    def history(self, invoice):
        # A locking read sees every committed row, also when a plain read does not.
        return [dict(row) for row in self.rows.values() if row["invoice"] == invoice], self.failures_for_invoice(invoice)

    def failures_for_invoice(self, invoice):
        return [dict(row) for row in self.failures.values() if row["invoice"] == invoice]

    def failures_for_organization(self, organization):
        return [dict(row) for row in self.failures.values() if row["organization"] == organization]

    def record_failure_once(self, row):
        if row["name"] in self.failures:
            return False
        self.failures[row["name"]] = {"settled_at": None, "settled_by": None, "settled_cents": 0,
                                      "settlement_reference": None, "tax_cents": 0, "settled_tax_cents": 0, **row}
        return True

    def settle_failure(self, name, values):
        self.failures[name].update(values)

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


REPAID_AT = REFUNDED_AT + timedelta(hours=1)
SECOND = "TEKLIF-P350-2"


def refunded(amount=7200):
    """A paid invoice and its refund. A full refund also ends the add-ons it opened."""
    invoices, entitlements, invoice = paid()
    base.deliver(refund_event(amount=amount), invoices, entitlements, refunds=Refunds(), at=REFUNDED_AT)
    return invoices, entitlements, invoice


def second_start(invoices, entitlements, *, quote=SECOND, stripe=None):
    later = base.signed_quote(quote)
    return base.start(quote=later, consents=base.Consents([base.consent(later)]), invoices=invoices,
                      entitlements=entitlements, at=REPAID_AT,
                      stripe=stripe or base.Stripe(session_id="cs_test_b2",
                                                   url="https://checkout.stripe.com/c/pay/cs_test_b2"))


class RepayAfterFullRefundTest(unittest.TestCase):
    """The owner's rule of 26 December 2026: after a full refund, a new payment can start in the same month."""

    def test_new_quote_can_be_paid_in_the_same_month(self):
        invoices, entitlements, _ = refunded()
        self.assertEqual(second_start(invoices, entitlements)["status"], "created")
        second = invoices.rows[payments.invoice_name(base.ORG, SECOND)]
        raw = base.event(second, event_id="evt_test_2").replace(b'"pi_test_1"', b'"pi_test_2"')
        # The refunded invoice no longer covers the month, so the new payment is no overlap.
        self.assertEqual(base.deliver(raw, invoices, entitlements, at=REPAID_AT), {"status": "paid"})
        opened = sorted(row["period_end"] for row in entitlements.rows.values() if row["invoice"] == second["name"])
        self.assertEqual(opened, [payments.add_month(REPAID_AT).isoformat()] * 2)

    def test_payment_after_a_full_refund_opens_the_rights(self):
        invoices, entitlements, invoice = refunded()
        # The new invoice was opened while the old one still blocked checkout, for example by an older release.
        name = payments.invoice_name(base.ORG, SECOND)
        invoices.rows[name] = {**invoices.rows[invoice["name"]], "name": name, "quote_id": SECOND, "status": "Open",
                               "checkout_session": "cs_test_b2", "payment_key": None, "paid_at": None,
                               "period_end": None, "payment_intent": None, "refunded_cents": 0}
        raw = base.event(invoices.rows[name], event_id="evt_test_3").replace(b'"pi_test_1"', b'"pi_test_2"')
        self.assertEqual(base.deliver(raw, invoices, entitlements, at=REPAID_AT), {"status": "paid"})
        self.assertEqual(len([row for row in entitlements.rows.values() if row["invoice"] == name]), 2)

    def test_partial_refund_still_blocks_a_new_payment(self):
        invoices, entitlements, _ = refunded(amount=1900)
        stripe = base.Stripe(session_id="cs_test_b2", url="https://checkout.stripe.com/c/pay/cs_test_b2")
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "Bu dönemin ödemesi alındı"):
            second_start(invoices, entitlements, stripe=stripe)
        self.assertEqual(stripe.calls, [])

    def test_refunded_quote_asks_for_a_new_quote(self):
        invoices, entitlements, _ = refunded()
        stripe = base.Stripe(session_id="cs_test_b2", url="https://checkout.stripe.com/c/pay/cs_test_b2")
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "iade edildi"):
            base.start(invoices=invoices, entitlements=entitlements, stripe=stripe, at=REPAID_AT)
        self.assertEqual(stripe.calls, [])

    def test_quote_page_shows_the_refund_and_no_button(self):
        invoices, _, invoice = refunded()
        row = invoices.rows[invoice["name"]]
        state = payments.payment_state({"status": "valid", "quote_id": base.QUOTE, "total": "72.00"},
                                       user=base.OWNER, is_owner=True, consent=base.consent(), invoice=row,
                                       now=REPAID_AT)
        self.assertEqual(state["status"], "refunded")
        self.assertEqual(state["invoice"], invoice["name"])
        html = base.render_quote({"status": "valid", "organization": base.ORG, "quote_id": base.QUOTE,
                                  "total": "72.00"}, state)
        self.assertIn("Bu teklifin ödemesi iade edildi.", html)
        self.assertIn("/idpass-invoice?invoice=", html)
        self.assertNotIn("<form", html)
        # A partial refund keeps the paid view.
        partial, _, partial_invoice = refunded(amount=1900)
        kept = payments.payment_state({"status": "valid"}, user=base.OWNER, is_owner=True, consent=None,
                                      invoice=partial.rows[partial_invoice["name"]], now=REPAID_AT)
        self.assertEqual(kept["status"], "paid")


class LiveEntitlements(base.Entitlements):
    """Reads the open period from the rows and keeps the Frappe insert rule for the period end."""

    def active_period(self, organization, now):
        return any(datetime.fromisoformat(row["period_end"]) > now for row in self.rows.values())

    def ensure(self, invoice):
        now = datetime.fromisoformat(invoice["paid_at"])
        if any(datetime.fromisoformat(row["period_end"]) > now and row["period_end"] != invoice["period_end"]
               for row in self.rows.values()):
            raise RuntimeError("Bu ek hizmet zaten kayıtlı veya dönem sonu farklı.")
        return super().ensure(invoice)


def refunded_before_the_rule():
    """The full refund was kept before the close rule existed. The add-ons stayed open."""
    invoices, _, invoice = base.paid_invoice()
    entitlements = LiveEntitlements()
    base.deliver(base.event(invoice), invoices, entitlements)
    send(refund_event(), invoices, Refunds(), at=REFUNDED_AT)
    return invoices, entitlements, invoices.rows[invoice["name"]]


class RefundedInvoiceReviewTest(unittest.TestCase):
    """Cases from the independent review of the repay rule."""

    def test_redelivered_paid_notice_of_a_refunded_invoice_opens_nothing(self):
        invoices, entitlements, invoice = refunded()
        # This invoice overlapped an earlier one, so it opened no add-on. Then both were refunded.
        entitlements.rows.clear()
        answer = base.deliver(base.event(invoice), invoices, entitlements, at=REPAID_AT)
        self.assertEqual(answer, {"status": "duplicate"})
        self.assertEqual(entitlements.rows, {})

    def test_checkout_closes_the_rights_of_an_old_full_refund(self):
        invoices, entitlements, _ = refunded_before_the_rule()
        self.assertTrue(entitlements.active_period(base.ORG, REPAID_AT))
        self.assertEqual(second_start(invoices, entitlements)["status"], "created")
        self.assertEqual(ends(entitlements), [REPAID_AT.isoformat()] * 2)

    def test_payment_closes_the_rights_of_an_old_full_refund_first(self):
        invoices, entitlements, invoice = refunded_before_the_rule()
        name = payments.invoice_name(base.ORG, SECOND)
        invoices.rows[name] = {**invoice, "name": name, "quote_id": SECOND, "status": "Open",
                               "checkout_session": "cs_test_b2", "payment_key": None, "paid_at": None,
                               "period_end": None, "payment_intent": None, "refunded_cents": 0}
        raw = base.event(invoices.rows[name], event_id="evt_test_4").replace(b'"pi_test_1"', b'"pi_test_2"')
        self.assertEqual(base.deliver(raw, invoices, entitlements, at=REPAID_AT), {"status": "paid"})
        old = sorted(row["period_end"] for row in entitlements.rows.values() if row["invoice"] == invoice["name"])
        self.assertEqual(old, [REPAID_AT.isoformat()] * 2)
        self.assertEqual(len([row for row in entitlements.rows.values() if row["invoice"] == name]), 2)

    def test_sales_document_of_a_full_refund_shows_no_paid_period(self):
        from control.tests import test_id_p289 as sales

        invoices, _, invoice = refunded()
        doc = sales.document(base.OWNER, invoices, invoice["name"])
        self.assertEqual((doc["balance"], doc["period_end"]), ("0.00", None))
        spec = importlib.util.spec_from_file_location("idpass_invoice_page_repay", sales.PAGE_DIR / "index.py")
        page = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(page)
        self.assertNotIn("Ödenen dönemin sonu", sales.render(page.with_texts(doc)))
        partial, _, partial_invoice = refunded(amount=1900)
        self.assertEqual(sales.document(base.OWNER, partial, partial_invoice["name"])["period_end"],
                         partial_invoice["period_end"])


if __name__ == "__main__":
    unittest.main()
