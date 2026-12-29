"""A refund that the provider first reports as succeeded and later as failed.

The money stays owed to the customer until a System Manager records how it was returned. The refund row
never changes. A failure row stands next to it. Closed add-ons stay closed and the month stays free for a
new payment. Test keys and made-up data only.
"""

import copy
import itertools
import json
import pathlib
import unittest
from datetime import timedelta
from types import SimpleNamespace

from control.idpass_cloud import payments
from control.tests import test_id_p287 as reconcile_base
from control.tests import test_id_p289 as sales
from control.tests import test_id_p350 as base
from control.tests import test_id_p356 as paddle_base
from control.tests.test_id_p292 import (REFUNDED_AT, REPAID_AT, SECOND, LiveEntitlements, Refunds, ends, paid,
                                        refund_event, second_start)

FAILED_AT = REFUNDED_AT + timedelta(minutes=30)
SETTLED_AT = REPAID_AT + timedelta(hours=1)
STAFF = "yetkili@deneme.example"


def failed_event(*, refund_id="re_test_1", amount=7200, kind="refund.failed", event_id="evt_test_f1", **more):
    event = json.loads(refund_event(refund_id=refund_id, amount=amount, status="failed", kind=kind,
                                    event_id=event_id))
    event["data"]["object"].update({"failure_reason": "expired_or_canceled_card", **more})
    return json.dumps(event).encode()


class Case(unittest.TestCase):
    def setUp(self):
        self.invoices, self.entitlements, paid_row = paid()
        self.name, self.period_end = paid_row["name"], paid_row["period_end"]
        self.refunds, self.logged = Refunds(), []

    @property
    def invoice(self):
        return self.invoices.rows[self.name]

    def deliver(self, raw, at=REFUNDED_AT):
        return base.deliver(raw, self.invoices, self.entitlements, refunds=self.refunds, at=at,
                            log=lambda reason, details: self.logged.append((reason, details.get("refund"))))

    def settle(self, refund="re_test_1", sent=7200, reference="DEKONT-1"):
        return payments.settle_failed_refund(
            {"refund": refund, "sent_cents": sent, "reference": reference}, user=STAFF, invoices=self.invoices,
            entitlements=self.entitlements, refunds=self.refunds, clock=lambda: SETTLED_AT)

    def document(self):
        return sales.document(base.OWNER, self.invoices, self.name, self.refunds)

    def refund_then_fail(self):
        self.deliver(refund_event())
        return self.deliver(failed_event(), at=FAILED_AT)


class FailedAfterSuccessTest(Case):
    def test_money_is_owed_and_the_refund_row_stays(self):
        self.deliver(refund_event())
        before = copy.deepcopy(self.refunds.rows)
        self.assertEqual(self.deliver(failed_event(), at=FAILED_AT), {"status": "refund-failed"})
        self.assertEqual(self.refunds.rows, before)
        (row,) = self.refunds.failures.values()
        self.assertEqual((row["name"], row["invoice"], row["amount_cents"], row["currency"], row["status"]),
                         ("re_test_1", self.name, 7200, "USD", "Open"))
        self.assertEqual((row["failure_reason"], row["failed_at"]),
                         ("expired_or_canceled_card", FAILED_AT.isoformat()))
        self.assertEqual(self.invoice["refunded_cents"], 0)
        self.assertEqual(self.logged, [("refund-failed", "re_test_1")])

    def test_repeated_notice_of_either_kind_changes_nothing(self):
        self.refund_then_fail()
        before = copy.deepcopy((self.invoices.rows, self.refunds.rows, self.refunds.failures, self.entitlements.rows))
        for raw in (failed_event(), failed_event(kind="refund.updated", event_id="evt_test_f2"), refund_event(),
                    refund_event(kind="refund.updated", event_id="evt_test_r2")):
            self.assertEqual(self.deliver(raw, at=REPAID_AT), {"status": "duplicate"})
        self.assertEqual((self.invoices.rows, self.refunds.rows, self.refunds.failures, self.entitlements.rows), before)
        self.assertEqual(len(self.logged), 1)

    def test_closed_add_ons_stay_closed_even_after_a_resent_payment_notice(self):
        self.refund_then_fail()
        self.assertEqual(ends(self.entitlements), [REFUNDED_AT.isoformat()] * 2)
        self.entitlements.rows.clear()
        self.assertEqual(self.deliver(base.event(self.invoice), at=REPAID_AT), {"status": "duplicate"})
        self.assertEqual(self.entitlements.rows, {})

    def test_same_month_can_be_paid_again_and_the_old_payment_stays_owed(self):
        self.refund_then_fail()
        self.assertEqual(second_start(self.invoices, self.entitlements)["status"], "created")
        second = self.invoices.rows[payments.invoice_name(base.ORG, SECOND)]
        raw = base.event(second, event_id="evt_test_2").replace(b'"pi_test_1"', b'"pi_test_2"')
        self.assertEqual(self.deliver(raw, at=REPAID_AT), {"status": "paid"})
        opened = [r["period_end"] for r in self.entitlements.rows.values() if r["invoice"] == second["name"]]
        self.assertEqual(opened, [payments.add_month(REPAID_AT).isoformat()] * 2)
        self.assertEqual(self.document()["owed"], "72.00")

    def test_failure_after_the_second_payment_leaves_the_new_payment_alone(self):
        self.entitlements = live = LiveEntitlements()
        live.ensure(self.invoice)
        self.deliver(refund_event())
        second_start(self.invoices, live)
        second = self.invoices.rows[payments.invoice_name(base.ORG, SECOND)]
        raw = base.event(second, event_id="evt_test_2").replace(b'"pi_test_1"', b'"pi_test_2"')
        self.deliver(raw, at=REPAID_AT)
        rights = copy.deepcopy(live.rows)
        self.assertEqual(self.deliver(failed_event(), at=SETTLED_AT), {"status": "refund-failed"})
        self.assertEqual(live.rows, rights)
        self.assertEqual(self.deliver(raw, at=SETTLED_AT), {"status": "duplicate"})

    def test_failed_partial_refund_keeps_the_month_paid(self):
        self.deliver(refund_event(amount=1900))
        self.deliver(failed_event(amount=1900), at=FAILED_AT)
        self.assertEqual(self.invoice["refunded_cents"], 0)
        self.assertEqual(ends(self.entitlements), [self.period_end] * 2)
        self.assertFalse(payments.fully_refunded(payments._clean_invoice(self.invoice)))
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "Bu dönemin ödemesi alındı"):
            second_start(self.invoices, self.entitlements)
        self.assertEqual(self.document()["owed"], "19.00")

    def test_one_of_two_partial_refunds_fails(self):
        self.deliver(refund_event(refund_id="re_test_a", amount=1900))
        self.deliver(refund_event(refund_id="re_test_b", amount=5300))
        self.deliver(failed_event(refund_id="re_test_b", amount=5300), at=FAILED_AT)
        self.assertEqual(self.invoice["refunded_cents"], 1900)
        self.assertTrue(payments.fully_refunded(payments._clean_invoice(self.invoice)))
        self.assertEqual((self.document()["refunded"], self.document()["owed"]), ("19.00", "53.00"))


class OrderTest(Case):
    def test_failure_before_success_gives_the_same_result(self):
        self.refund_then_fail()
        expected = (self.invoice["refunded_cents"], set(self.refunds.rows), set(self.refunds.failures),
                    self.document()["owed"], payments.fully_refunded(payments._clean_invoice(self.invoice)))
        self.setUp()
        self.assertEqual(self.deliver(failed_event()), {"status": "refund-failed"})
        # Nothing shows yet that the add-ons were closed, so they stay open until the late notice.
        self.assertEqual(ends(self.entitlements), [self.period_end] * 2)
        self.assertEqual(self.deliver(refund_event(), at=FAILED_AT), {"status": "refunded", "reason": "refund-failed"})
        self.assertEqual(ends(self.entitlements), [FAILED_AT.isoformat()] * 2)
        self.assertEqual((self.invoice["refunded_cents"], set(self.refunds.rows), set(self.refunds.failures),
                          self.document()["owed"], payments.fully_refunded(payments._clean_invoice(self.invoice))),
                         expected)
        self.assertEqual(self.deliver(refund_event(), at=REPAID_AT), {"status": "duplicate"})

    def test_movements_show_the_refund_before_its_failure(self):
        made, failed = base.NOW + timedelta(hours=1), base.NOW + timedelta(hours=1, minutes=30)
        self.deliver(stamped(failed_event(), made=made, sent=failed))
        self.deliver(stamped(refund_event(), made=made, sent=made), at=FAILED_AT)
        self.assertEqual([m["kind"] for m in self.document()["movements"]], ["payment", "refund", "refund-failed"])

    def test_late_success_after_the_debt_was_settled_counts_the_money_once(self):
        self.deliver(failed_event(amount=3600))
        self.settle(sent=3600)
        self.assertEqual(self.invoice["refunded_cents"], 3600)
        self.deliver(refund_event(amount=3600), at=SETTLED_AT)
        self.assertEqual(self.invoice["refunded_cents"], 3600)
        self.assertEqual(ends(self.entitlements), [self.period_end] * 2)

    def test_wrong_unknown_and_too_large_failures_are_only_logged(self):
        self.deliver(refund_event(amount=1900))
        for raw, reason in ((failed_event(amount=1800), "refund-mismatch"),
                            (failed_event(refund_id="re_test_x", amount=7300), "refund-too-large"),
                            (failed_event(payment_intent="pi_test_unknown"), "unknown-payment"),
                            (failed_event(currency="eur"), "refund-mismatch")):
            with self.subTest(reason):
                self.assertEqual(self.deliver(raw), {"status": "kept", "reason": reason})
        self.assertEqual((self.refunds.failures, self.invoice["refunded_cents"]), ({}, 1900))

    def test_canceled_refund_is_logged_and_changes_nothing(self):
        self.deliver(refund_event())
        self.assertEqual(self.deliver(failed_event(status="canceled")), {"status": "kept", "reason": "refund-canceled"})
        self.assertEqual((self.refunds.failures, self.invoice["refunded_cents"]), ({}, 7200))


def stamped(raw, *, made, sent):
    """The same notice with Stripe's own times: when the refund was created and when the event happened."""
    event = json.loads(raw)
    event["created"] = int(sent.timestamp())
    event["data"]["object"]["created"] = int(made.timestamp())
    return json.dumps(event).encode()


class EveryOrderTest(Case):
    """Stripe promises no order. Every order must end like the true one."""

    ARRIVED = base.NOW + timedelta(days=9)

    def run_order(self, order, notices):
        self.setUp()
        for key in order:
            self.deliver(notices[key], at=self.ARRIVED)
        row = payments._clean_invoice(self.invoice)
        return (row["refunded_cents"], self.document()["owed"], payments.fully_refunded(row),
                ends(self.entitlements) == [self.period_end] * 2)

    def check(self, true_order, notices, expected, *, unless=lambda order: False):
        self.assertEqual(self.run_order(true_order, notices), expected)
        for order in itertools.permutations(true_order):
            with self.subTest(order=order):
                got = self.run_order(order, notices)
                self.assertEqual(got[:2], expected[:2])
                if not unless(order):
                    self.assertEqual(got, expected)

    def notices(self, *rows):
        made = {}
        for key, refund, amount, created, failed in rows:
            start, end = base.NOW + timedelta(hours=created), base.NOW + timedelta(hours=failed or 0)
            made[key + "+"] = stamped(refund_event(refund_id=refund, amount=amount), made=start, sent=start)
            if failed:
                made[key + "-"] = stamped(failed_event(refund_id=refund, amount=amount), made=start, sent=end)
        return made

    def test_full_refund_and_its_replacement(self):
        both = self.notices(("a", "re_test_a", 7200, 1, 24), ("b", "re_test_b", 7200, 30, 60))
        self.check(("a+", "a-", "b+", "b-"), both, (0, "72.00", True, False))
        one = self.notices(("a", "re_test_a", 7200, 1, 24), ("b", "re_test_b", 7200, 30, None))
        self.check(("a+", "a-", "b+"), one, (7200, "0.00", True, False))

    def test_partial_refund_and_its_replacement(self):
        # Until the first failure is known, both refunds look paid and the payment looks fully returned.
        # That closes the add-ons, and a closed add-on never reopens. The amounts are right in every order.
        def unknown_failure(order):
            return "a-" in order[max(order.index("a+"), order.index("b+")):]

        one = self.notices(("a", "re_test_a", 3600, 1, 24), ("b", "re_test_b", 3600, 30, None))
        self.check(("a+", "a-", "b+"), one, (3600, "36.00", False, True), unless=unknown_failure)
        # Nobody has recorded yet that both failures are the same money, so both are shown.
        both = self.notices(("a", "re_test_a", 3600, 1, 24), ("b", "re_test_b", 3600, 30, 60))
        self.check(("a+", "a-", "b+", "b-"), both, (0, "72.00", False, True), unless=unknown_failure)

    def test_two_partial_refunds_that_were_a_full_refund(self):
        both = self.notices(("a", "re_test_a", 1900, 1, 24), ("b", "re_test_b", 5300, 2, 25))
        self.check(("a+", "b+", "a-", "b-"), both, (0, "72.00", True, False))
        one = self.notices(("a", "re_test_a", 1900, 1, None), ("b", "re_test_b", 5300, 2, 25))
        self.check(("a+", "b+", "b-"), one, (1900, "53.00", True, False))


class SettleTest(Case):
    def test_debt_stays_visible_until_the_result_is_recorded_once(self):
        self.refund_then_fail()
        doc = self.document()
        self.assertEqual((doc["refunded"], doc["owed"], doc["period_end"]), ("0.00", "72.00", None))
        self.assertEqual(self.settle(sent="7200"), {"status": "settled", "refund": "re_test_1"})
        row = self.refunds.failures["re_test_1"]
        self.assertEqual((row["status"], row["settled_by"], row["settled_at"], row["settled_cents"],
                          row["settlement_reference"]), ("Settled", STAFF, SETTLED_AT.isoformat(), 7200, "DEKONT-1"))
        self.assertEqual(self.settle(), {"status": "duplicate", "refund": "re_test_1"})
        with self.assertRaises(payments.InvalidRequest):
            self.settle(reference="DEKONT-2")
        doc = self.document()
        self.assertEqual((doc["refunded"], doc["owed"], doc["balance"]), ("72.00", "0.00", "0.00"))
        self.assertEqual([m["kind"] for m in doc["movements"]], ["payment", "refund", "refund-failed", "refund-settled"])

    def test_a_new_provider_refund_carries_the_debt_and_counts_once(self):
        self.refund_then_fail()
        with self.assertRaisesRegex(payments.InvalidRequest, "ödenmemiş"):
            self.settle(sent=0, reference="re_test_2")
        self.assertEqual(self.deliver(refund_event(refund_id="re_test_2"), at=REPAID_AT), {"status": "refunded"})
        # All the money is back. The record still waits for a person.
        self.assertEqual(self.document()["owed"], "0.00")
        self.assertEqual(self.refunds.failures["re_test_1"]["status"], "Open")
        with self.assertRaisesRegex(payments.InvalidRequest, "daha önce döndü"):
            self.settle()
        self.settle(sent=0, reference="re_test_2")
        self.assertEqual((self.invoice["refunded_cents"], self.document()["owed"]), (7200, "0.00"))

    def test_money_that_went_back_in_two_pieces(self):
        for total, piece in ((7200, 4000), (3600, 2000)):
            with self.subTest(total):
                self.setUp()
                self.deliver(refund_event(amount=total))
                self.deliver(failed_event(amount=total), at=FAILED_AT)
                self.deliver(refund_event(refund_id="re_test_2", amount=piece), at=REPAID_AT)
                with self.assertRaisesRegex(payments.InvalidRequest, "ödenmemiş"):
                    self.settle(sent=100)
                self.settle(sent=total - piece)
                self.assertEqual((self.invoice["refunded_cents"], self.document()["owed"]), (total, "0.00"))
                self.assertEqual(self.document()["movements"][-1]["amount"], f"{(total - piece) // 100}.00")
        # The partial case never returned the whole payment, so the add-ons stay open.
        self.assertEqual(ends(self.entitlements), [self.period_end] * 2)

    def test_an_earlier_refund_does_not_carry_the_debt(self):
        self.deliver(refund_event(refund_id="re_test_a", amount=1900))
        self.deliver(refund_event(refund_id="re_test_b", amount=1900), at=FAILED_AT)
        self.deliver(failed_event(refund_id="re_test_b", amount=1900), at=REPAID_AT)
        with self.assertRaisesRegex(payments.InvalidRequest, "ödenmemiş"):
            self.settle("re_test_b", 0, "re_test_a")

    def test_failed_replacement_opens_its_own_debt(self):
        self.refund_then_fail()
        self.deliver(refund_event(refund_id="re_test_2"), at=REPAID_AT)
        self.settle(sent=0, reference="re_test_2")
        self.deliver(failed_event(refund_id="re_test_2"), at=SETTLED_AT)
        self.assertEqual((self.invoice["refunded_cents"], self.document()["owed"]), (0, "72.00"))

    def test_replacement_that_failed_before_the_record_leaves_one_debt(self):
        for amount in (7200, 3600):
            for succeeded_first in (True, False):
                for first, second in (("re_test_1", "re_test_2"), ("re_test_2", "re_test_1")):
                    with self.subTest(amount=amount, succeeded_first=succeeded_first, first=first):
                        self.setUp()
                        self.deliver(refund_event(amount=amount))
                        self.deliver(failed_event(amount=amount), at=FAILED_AT)
                        if succeeded_first:
                            self.deliver(refund_event(refund_id="re_test_2", amount=amount), at=REPAID_AT)
                        self.deliver(failed_event(refund_id="re_test_2", amount=amount), at=REPAID_AT)
                        self.settle(first, 0, second)
                        self.assertEqual(self.document()["owed"], f"{amount // 100}.00")
                        # The last debt needs real money. Two debts cannot close each other.
                        with self.assertRaisesRegex(payments.InvalidRequest, "ödenmemiş"):
                            self.settle(second, 0, first)
                        self.settle(second, amount)
                        self.assertEqual((self.invoice["refunded_cents"], self.document()["owed"]), (amount, "0.00"))

    def test_one_receipt_counts_once(self):
        self.deliver(failed_event(refund_id="re_test_a", amount=3600))
        self.deliver(failed_event(refund_id="re_test_b", amount=3600))
        self.settle("re_test_a", 3600)
        with self.assertRaisesRegex(payments.InvalidRequest, "dekont numarası"):
            self.settle("re_test_b", 3600)
        self.settle("re_test_b", 0)
        self.assertEqual((self.invoice["refunded_cents"], self.document()["owed"]), (3600, "0.00"))

    def test_one_transfer_can_pay_two_debts(self):
        for refund, amount in (("re_test_a", 1900), ("re_test_b", 5300)):
            self.deliver(refund_event(refund_id=refund, amount=amount))
        for refund, amount in (("re_test_a", 1900), ("re_test_b", 5300)):
            self.deliver(failed_event(refund_id=refund, amount=amount), at=FAILED_AT)
        self.settle("re_test_a", 1900)
        with self.assertRaisesRegex(payments.InvalidRequest, "/2, /3"):
            self.settle("re_test_b", 5300)
        self.settle("re_test_b", 5300, "DEKONT-1/2")
        self.assertEqual((self.invoice["refunded_cents"], self.document()["owed"]), (7200, "0.00"))

    def test_settling_a_never_succeeded_full_refund_closes_the_add_ons(self):
        self.deliver(failed_event())
        self.settle()
        self.assertEqual(ends(self.entitlements), [SETTLED_AT.isoformat()] * 2)

    def test_bad_requests_change_nothing(self):
        self.refund_then_fail()
        for values in (("re_test_yok", 7200, "X"), ("re_test_1", "72.00", "X"), ("re_test_1", 7200, " "),
                       ("re_test_1", 7200, "x" * 141), ("re_test_1", 7200, "a\nb"), (None, 7200, "X"),
                       ("re_test_1", -1, "X"), ("re_test_1", 7201, "X"), ("re_test_1", None, "X"),
                       ("re_test_1", True, "X"), ("re_test_1", 0, "re_test_1")):
            with self.subTest(values), self.assertRaises(payments.InvalidRequest):
                self.settle(*values)
        self.assertEqual(self.refunds.failures["re_test_1"]["status"], "Open")

    def test_only_a_system_manager_reaches_the_endpoint(self):
        class Refused(Exception):
            pass

        def throw(message, kind):
            raise kind(message)

        f = SimpleNamespace(get_roles=lambda: ["Customer"], throw=throw, PermissionError=Refused)
        original, payments._frappe = payments._frappe, f
        try:
            with self.assertRaises(Refused):
                payments.settle_refund(refund="re_test_1", sent_cents="7200", reference="X")
        finally:
            payments._frappe = original


class ViewsTest(Case):
    def test_customer_pages_do_not_claim_the_money_arrived(self):
        self.refund_then_fail()
        quote = {"status": "valid", "organization": base.ORG, "quote_id": base.QUOTE, "total": "72.00"}
        state = payments.payment_state(quote, user=base.OWNER, is_owner=True, consent=base.consent(),
                                       invoice=self.invoice, now=REPAID_AT)
        self.assertEqual(state["status"], "refund-owed")
        html = base.render_quote(quote, state)
        self.assertNotIn("ödemesi iade edildi", html)
        self.assertNotIn("<form", html)
        self.assertIn("güncel teklif isteyin", html)
        page = sales.render(self.document())
        self.assertIn("İade size ulaşmadı", page)
        self.assertIn("Size borcumuz", page)
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "güncel teklif|Güncel teklif") as caught:
            base.start(invoices=self.invoices, entitlements=self.entitlements, at=REPAID_AT)
        self.assertNotIn("iade edildi", str(caught.exception))
        self.assertNotIn("Kalan ödeme", page)
        self.settle()
        self.assertNotIn("Size borcumuz", sales.render(self.document()))

    def test_quote_page_keeps_an_old_debt_in_view_after_a_new_payment(self):
        self.refund_then_fail()
        second_start(self.invoices, self.entitlements)
        second = self.invoices.rows[payments.invoice_name(base.ORG, SECOND)]
        self.deliver(base.event(second, event_id="evt_test_2").replace(b'"pi_test_1"', b'"pi_test_2"'), at=REPAID_AT)
        f = base.site(base.OWNER)
        f.db.rows["Idpass Invoice"] = self.invoices.rows
        f.db.rows["Idpass Refund Failure"] = self.refunds.failures
        quote = {"status": "valid", "organization": base.ORG, "quote_id": SECOND, "total": "72.00"}

        def page():
            return base.render_quote(quote, base.quote_page.payment_panel(f, quote))

        self.assertIn("Ödeme alındı.", page())
        self.assertIn("Size borcumuz", page())
        self.assertIn("/idpass-invoice?invoice=" + self.name, page())
        self.assertIn("IDP-" + self.name[:12].upper(), page())

        def broken(*_args, **_named):
            raise RuntimeError("database busy")

        used = base.quote_page._payments
        reader, used.open_debts = used.open_debts, broken
        try:
            # The debt cannot be read. The page says so and keeps the payment result.
            self.assertIn("şu anda gösteremiyoruz", page())
            self.assertIn("Ödeme alındı.", page())
        finally:
            used.open_debts = reader
        original, used.payment_state = used.payment_state, broken
        try:
            self.assertIn("72.00 USD", page())
        finally:
            used.payment_state = original
        self.settle()
        self.assertNotIn("Size borcumuz", page())
        self.assertIn("Ödeme alındı.", page())

    def test_system_manager_records_the_result_through_the_endpoint(self):
        self.refund_then_fail()
        f = base.site(STAFF)
        f.get_roles = lambda: ["System Manager"]
        f.db.rows["Idpass Invoice"] = self.invoices.rows
        f.db.rows["Idpass Refund"] = self.refunds.rows
        f.db.rows["Idpass Refund Failure"] = self.refunds.failures
        original, payments._frappe = payments._frappe, f
        try:
            answer = payments.settle_refund(refund="re_test_1", sent_cents="7200", reference="DEKONT-1")
        finally:
            payments._frappe = original
        self.assertEqual(answer, {"status": "settled", "refund": "re_test_1"})
        self.assertEqual(self.refunds.failures["re_test_1"]["settled_by"], STAFF)
        self.assertEqual(self.invoice["refunded_cents"], 7200)

    def test_reconcile_leaves_out_money_returned_another_way(self):
        self.refund_then_fail()
        self.settle()
        view = reconcile_base.view(self.invoice, refunded=0)
        self.assertEqual(payments.reconcile_payment(self.invoice, view)["problems"], ["refunded"])
        self.assertEqual(payments.reconcile_payment(self.invoice, view, settled_elsewhere=7200)["problems"], [])


class PaddleTest(unittest.TestCase):
    """Paddle documents "approved" as final for a refund and has no failure notice."""

    def test_reversed_refund_is_logged_and_rejected_refund_is_ignored(self):
        source = json.loads((pathlib.Path(__file__).resolve().parents[2]
                             / "tests/fixtures/paddle-sandbox/adjustment-refund.json").read_text(encoding="utf-8"))
        invoices, refunds, logged = base.Invoices(), Refunds(), []
        for status, expected in (("rejected", {"status": "ignored"}),
                                 ("reversed", {"status": "kept", "reason": "refund-reversed"})):
            source["data"]["status"] = status
            raw = json.dumps(source).encode()
            answer = payments.apply_paddle_event(raw, paddle_base.paddle_header(raw), secret=paddle_base.HOOK_SECRET,
                                                 invoices=invoices, entitlements=base.Entitlements(),
                                                 refunds=refunds, clock=lambda: base.NOW,
                                                 log=lambda reason, details: logged.append(reason))
            self.assertEqual(answer, expected)
        self.assertEqual((logged, refunds.rows, refunds.failures), (["refund-reversed"], {}, {}))


class PaddleManualReportTest(unittest.TestCase):
    """Paddle tells a person, not the system, that a refund failed. A System Manager opens the debt."""

    LATER = base.NOW + timedelta(days=3)

    def setUp(self):
        self.refunds, self.logged = Refunds(), []
        self.invoices, self.entitlements, row = paddle_base.opened()
        paddle_base.deliver(paddle_base.paid_event(row), self.invoices, self.entitlements)
        raw = paddle_base.refund_event()
        self.refund = json.loads(raw)["data"]["id"]
        paddle_base.deliver(raw, self.invoices, self.entitlements, refunds=self.refunds)
        self.name = row["name"]

    @property
    def invoice(self):
        return self.invoices.rows[self.name]

    def report(self, **changes):
        body = {"refund": self.refund, "document": payments.document_number(self.name), "amount_cents": "7200", "failed_on": "2026-12-26", "reference": "PADDLE-1",
                **changes}
        return payments.report_failed_refund(body, user=STAFF, invoices=self.invoices, refunds=self.refunds,
                                             entitlements=self.entitlements, clock=lambda: self.LATER,
                                             log=lambda reason, details: self.logged.append(reason))

    def test_report_opens_the_same_debt_as_a_provider_notice(self):
        self.assertEqual(self.invoice["refunded_cents"], 7200)
        before, rights = copy.deepcopy(self.refunds.rows), copy.deepcopy(self.entitlements.rows)
        self.assertEqual(self.report(), {"status": "refund-failed", "refund": self.refund})
        self.assertEqual((self.refunds.rows, self.entitlements.rows), (before, rights))
        (row,) = self.refunds.failures.values()
        self.assertEqual((row["name"], row["invoice"], row["amount_cents"], row["status"], row["failed_at"]),
                         (self.refund, self.name, 7200, "Open", "2026-12-26T00:00:00+00:00"))
        self.assertEqual((row["reported_by"], row["report_reference"]), (STAFF, "PADDLE-1"))
        self.assertEqual(self.invoice["refunded_cents"], 0)
        self.assertTrue(payments.fully_refunded(payments._clean_invoice(self.invoice)))
        self.assertEqual(self.logged, ["refund-failed"])
        (debt,) = payments.open_debts(base.ORG, invoices=self.invoices, refunds=self.refunds)
        self.assertEqual(debt["owed"], "72.00")

    def test_second_report_and_resent_refund_notice_change_nothing(self):
        self.report()
        before = copy.deepcopy((self.invoices.rows, self.refunds.rows, self.refunds.failures))
        self.assertEqual(self.report(reference="PADDLE-2"), {"status": "duplicate", "refund": self.refund})
        self.assertEqual(paddle_base.deliver(paddle_base.refund_event(), self.invoices, self.entitlements,
                                             refunds=self.refunds), {"status": "duplicate"})
        self.assertEqual((self.invoices.rows, self.refunds.rows, self.refunds.failures), before)
        self.assertEqual(self.logged, ["refund-failed"])

    def test_reported_debt_is_settled_like_any_other(self):
        self.report()
        payments.settle_failed_refund({"refund": self.refund, "sent_cents": 7200, "reference": "DEKONT-1"},
                                      user=STAFF, invoices=self.invoices, entitlements=self.entitlements,
                                      refunds=self.refunds, clock=lambda: self.LATER)
        self.assertEqual(self.invoice["refunded_cents"], 7200)
        self.assertEqual(payments.open_debts(base.ORG, invoices=self.invoices, refunds=self.refunds), [])

    def test_wrong_reports_change_nothing(self):
        for changes in ({"refund": "adj_" + "0" * 26}, {"refund": "re_test_1"}, {"refund": None},
                        {"amount_cents": "7100"}, {"amount_cents": None}, {"failed_on": "2026-12-24"},
                        {"failed_on": "2026-12-29"}, {"failed_on": "26.12.2026"}, {"failed_on": None},
                        {"reference": " "}, {"reference": "a\nb"}, {"reference": "x" * 141}, {"extra": 1},
                        {"document": None}, {"document": "IDP-000000000000"}, {"reference": "<a@example.test>"}):
            with self.subTest(changes), self.assertRaises(payments.InvalidRequest):
                self.report(**changes)
        self.assertEqual((self.refunds.failures, self.invoice["refunded_cents"], self.logged), ({}, 7200, []))

    def endpoint(self, *roles, kept=None):
        class Refused(Exception):
            pass

        def throw(message, kind):
            raise kind(message)

        f = base.site(STAFF)
        f.get_roles, f.throw, f.PermissionError = (lambda: list(roles)), throw, Refused
        f.log_error = lambda title, message: self.logged.append(title)
        f.db.rows.update({"Idpass Invoice": self.invoices.rows, "Idpass Refund": self.refunds.rows,
                          **({"Idpass Refund Failure": kept} if kept else {})})
        original, payments._frappe = payments._frappe, f
        try:
            return f, Refused, payments.report_refund_failure(refund=self.refund, amount_cents="7200",
                                                              document=payments.document_number(self.name),
                                                              failed_on="2026-12-26", reference="PADDLE-1")
        except Refused:
            return f, Refused, None
        finally:
            payments._frappe = original

    def test_only_a_system_manager_opens_a_debt_through_the_endpoint(self):
        f, _, answer = self.endpoint("Customer")
        self.assertIsNone(answer)
        self.assertNotIn("Idpass Refund Failure", f.db.rows)
        self.assertEqual(self.invoice["refunded_cents"], 7200)
        f, _, answer = self.endpoint("System Manager")
        self.assertEqual(answer, {"status": "refund-failed", "refund": self.refund})
        (row,) = f.db.rows["Idpass Refund Failure"].values()
        self.assertEqual((row["amount_cents"], row["reported_by"]), (7200, STAFF))
        self.assertEqual(self.invoice["refunded_cents"], 0)
        self.assertEqual(self.logged, ["idpass Paddle refund-failed"])
        kept = f.db.rows["Idpass Refund Failure"]
        _, _, answer = self.endpoint("System Manager", kept=kept)
        self.assertEqual((answer["status"], len(kept), len(self.logged)), ("duplicate", 1, 1))

    def test_message_for_a_bad_reference_names_the_field_and_the_signs(self):
        with self.assertRaisesRegex(payments.InvalidRequest, "^Mesaj numarası geçersiz.*< ve >"):
            self.report(reference="<a@example.test>")
        self.report()
        with self.assertRaisesRegex(payments.InvalidRequest, "^Dekont numarası geçersiz.*< ve >"):
            payments.settle_failed_refund({"refund": self.refund, "sent_cents": 7200, "reference": "<1>"},
                                          user=STAFF, invoices=self.invoices, entitlements=self.entitlements,
                                          refunds=self.refunds, clock=lambda: self.LATER)

    def test_message_for_a_wrong_amount_says_the_tax_is_left_out(self):
        # Paddle's page shows 86.40 with tax. The kept refund and the debt hold 72.00 without tax.
        with self.assertRaisesRegex(payments.InvalidRequest, "Vergisiz"):
            self.report(amount_cents="8640")

    def test_same_day_failure_never_stands_before_the_refund(self):
        self.report(failed_on="2026-12-25")
        self.assertEqual(self.refunds.failures[self.refund]["failed_at"], self.refunds.rows[self.refund]["created_at"])
        kinds = [m["kind"] for m in sales.document(base.OWNER, self.invoices, self.name, self.refunds)["movements"]]
        self.assertEqual(kinds, ["payment", "refund", "refund-failed"])

    def test_new_refund_after_the_report_carries_the_debt(self):
        self.report()
        raw = paddle_base.refund_event(adjustment="adj_" + "1" * 26).replace(b"2026-12-25T10:59", b"2026-12-27T10:59")
        self.assertEqual(paddle_base.deliver(raw, self.invoices, self.entitlements, refunds=self.refunds,
                                             at=self.LATER), {"status": "refunded"})
        self.assertEqual(self.invoice["refunded_cents"], 7200)


class FrappeStoreTest(unittest.TestCase):
    def test_rows_are_read_with_a_lock_and_a_debt_is_settled_with_a_direct_update(self):
        calls = []
        saved = {"name": "re_test_1", "invoice": "f1", "amount_cents": 5}

        class Database:
            def get_value(self, kind, name, field):
                calls.append(("read", kind, name, field))
                return saved[field]

            def get_values(self, kind, filters, fields, as_dict=False, for_update=False):
                calls.append(("list", kind, filters, for_update))
                return [saved]

            def set_value(self, kind, name, values):
                calls.append(("write", kind, name, values))

        store = payments.FrappeRefunds(SimpleNamespace(db=Database()))
        self.assertEqual(store.invoice_of_failure("re_test_1"), "f1")
        self.assertEqual(store.history("f1"), ([saved], [saved]))
        self.assertEqual(store.failures_for_invoice("f1"), [saved])
        store.settle_failure("re_test_1", {"status": "Settled"})
        self.assertEqual(calls, [
            ("read", "Idpass Refund Failure", "re_test_1", "invoice"),
            ("list", "Idpass Refund", {"invoice": "f1"}, True),
            ("list", "Idpass Refund Failure", {"invoice": "f1"}, True),
            ("list", "Idpass Refund Failure", {"invoice": "f1"}, False),
            ("write", "Idpass Refund Failure", "re_test_1", {"status": "Settled"})])

    def test_doctypes_hold_every_field_the_code_reads(self):
        folder = pathlib.Path(payments.__file__).parent / "idpass_cloud/doctype"
        for name, fields in (("idpass_refund", payments.REFUND_FIELDS),
                             ("idpass_refund_failure", payments.REFUND_FAILURE_FIELDS),
                             ("idpass_invoice", payments.INVOICE_FIELDS)):
            doc = json.loads((folder / name / f"{name}.json").read_text(encoding="utf-8"))
            self.assertEqual({f["fieldname"] for f in doc["fields"]}, set(fields) - {"name"})
            self.assertEqual(doc["field_order"], [f["fieldname"] for f in doc["fields"]])
            self.assertEqual(doc["permissions"], [{"role": "System Manager", "read": 1}])


if __name__ == "__main__":
    unittest.main()
