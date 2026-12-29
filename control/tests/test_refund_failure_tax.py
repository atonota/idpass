"""The debt of a failed Paddle refund holds the tax that the customer paid. Test keys and made-up data only."""

import json
import pathlib
import re
import unittest
import unittest.mock

from control.idpass_cloud import payments
from control.tests import test_id_p289 as sales
from control.tests import test_id_p350 as base
from control.tests import test_id_p356 as paddle_base
from control.tests import test_refund_failure as failure_base
from control.tests.test_id_p292 import Refunds

STAFF = failure_base.STAFF


class DebtWithTaxTest(unittest.TestCase):
    """The customer paid the tax to Paddle too. The debt of a failed refund holds it."""

    NEW = "adj_" + "1" * 26
    LATER = failure_base.PaddleManualReportTest.LATER
    report = failure_base.PaddleManualReportTest.report
    invoice = failure_base.PaddleManualReportTest.invoice

    def start(self, **totals):
        self.refunds, self.logged = Refunds(), []
        self.invoices, self.entitlements, row = paddle_base.opened()
        self.name = row["name"]
        paddle_base.deliver(paddle_base.paid_event(row), self.invoices, self.entitlements)
        self.refund = self.send(**totals)

    def send(self, refund=None, day=25, **totals):
        event = json.loads(paddle_base.refund_event(adjustment=refund))
        event["data"]["totals"].update(totals)
        event["data"]["totals"] = {k: v for k, v in event["data"]["totals"].items() if v is not None}
        event["data"]["created_at"] = f"2026-12-{day}T10:59:00.000000Z"
        paddle_base.deliver(json.dumps(event).encode(), self.invoices, self.entitlements, refunds=self.refunds,
                            at=self.LATER, log=lambda reason, details: self.logged.append(reason))
        return event["data"]["id"]

    def settle(self, sent, refund=None, reference="DEKONT-1", tax=None):
        return payments.settle_failed_refund({"refund": refund or self.refund, "sent_cents": sent, "reference": reference,
                                              "sent_tax_cents": tax},
                                             user=STAFF, invoices=self.invoices, entitlements=self.entitlements,
                                             refunds=self.refunds, clock=lambda: self.LATER)

    def debts(self):
        return [(d["owed"], d["tax"]) for d in
                payments.open_debts(base.ORG, invoices=self.invoices, refunds=self.refunds)]

    def document(self):
        return sales.document(base.OWNER, self.invoices, self.name, self.refunds)

    def test_document_shows_the_debt_with_its_tax_and_the_invoice_without(self):
        self.start()
        self.report()
        doc = self.document()
        self.assertEqual((doc["total"], doc["owed"], doc["owed_tax"]), ("72.00", "86.40", "14.40"))
        self.assertEqual(self.settle(8640), {"status": "settled", "refund": self.refund})
        self.assertEqual(self.settle(8640)["status"], "duplicate")
        doc = self.document()
        self.assertEqual((doc["refunded"], doc["owed"], doc["owed_tax"]), ("72.00", "0.00", "0.00"))
        row = self.refunds.failures[self.refund]
        self.assertEqual((row["settled_cents"], row["settled_tax_cents"]), (7200, 1440))

    def page(self, name, **context):
        import jinja2
        source = (pathlib.Path(payments.__file__).parent / "www" / name / "index.html").read_text(encoding="utf-8")
        body = source[source.index("{% block page_content %}") + 24:source.rindex("{% endblock %}")]
        html = jinja2.Environment(autoescape=True).from_string(body).render(_=str, **context)
        return " ".join(re.sub(r"<[^>]+>", " ", html).split())

    def pages(self):
        debts = payments.open_debts(base.ORG, invoices=self.invoices, refunds=self.refunds)
        return [self.page("idpass-invoice", doc=self.document()),
                self.page("idpass-quote", quote={"status": "x", "message": ""},
                          payment={"status": "unavailable", "debts": debts})]

    def test_pages_say_which_amount_holds_the_tax(self):
        self.start()
        self.report()
        text = self.page("idpass-invoice", doc=self.document())
        self.assertIn("Size borcumuz: 86.40 USD Bu tutara 14.40 USD vergi dahildir.", text)
        self.assertIn("Ödeme: 72.00 USD (vergisiz)", text)
        self.assertNotIn("Bu listedeki", text)
        debts = payments.open_debts(base.ORG, invoices=self.invoices, refunds=self.refunds)
        text = self.page("idpass-quote", quote={"ok": False, "message": ""},
                         payment={"status": "unavailable", "debts": debts})
        self.assertIn("86.40 USD Bu tutara 14.40 USD vergi dahildir.", text)
        self.settle(8640)
        text = self.page("idpass-invoice", doc=self.document())
        self.assertIn("İade başka yoldan yapıldı: 72.00 USD (vergisiz) Vergi dahil: 86.40 USD", text)
        self.assertNotIn("Size borcumuz", text)

    def test_pages_name_no_tax_if_there_is_none(self):
        self.start(tax="0", total="7200")
        self.report(amount_cents="7200")
        self.assertNotIn("vergi dahildir", self.page("idpass-invoice", doc=self.document()))
        self.settle(7200)
        self.assertNotIn("Vergi dahil:", self.page("idpass-invoice", doc=self.document()))

    def test_debt_without_its_tax_is_not_settled(self):
        self.start()
        self.report()
        for sent in (0, 7200, 8639, 8641):
            with self.subTest(sent), self.assertRaises(payments.InvalidRequest):
                self.settle(sent)
        self.assertEqual(self.debts(), [("86.40", "14.40")])

    def test_new_refund_carries_its_own_tax(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27, subtotal="3600", tax="720", total="4320")
        self.assertEqual(self.debts(), [("43.20", "7.20")])
        with self.assertRaises(payments.InvalidRequest):
            self.settle(3600, tax=0)
        self.settle(4320, tax=720)
        self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))

    def test_full_new_refund_closes_the_debt_with_zero(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27)
        self.assertEqual(self.debts(), [])
        self.settle(0, reference=self.NEW)
        self.assertEqual(self.invoice["refunded_cents"], 7200)

    def test_odd_cents_still_close_for_every_split(self):
        # Paddle rounds the tax of each refund by itself.
        for part in range(1, 7200, 397):
            tax = round(part * 1441 / 7200)
            with self.subTest(part):
                self.start(tax="1441", total="8641")
                self.report(amount_cents="8641")
                self.send(self.NEW, day=27, subtotal=str(part), tax=str(tax), total=str(part + tax))
                self.settle(8641 - part - tax, tax=1441 - tax)
                self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))

    def test_a_refund_one_cent_below_the_invoice_can_be_settled(self):
        self.start(subtotal="7199", tax="1440", total="8639")
        self.report(amount_cents="8639")
        self.settle(8639)
        row = self.refunds.failures[self.refund]
        self.assertEqual((row["settled_cents"], row["settled_tax_cents"], self.debts()), (7199, 1440, []))

    def test_three_partial_refunds_keep_their_own_cents(self):
        self.start(subtotal="833", tax="167", total="1000")
        ids = [self.refund, self.send("adj_" + "2" * 26, day=26, subtotal="833", tax="167", total="1000"),
               self.send("adj_" + "3" * 26, day=27, subtotal="5533", tax="1107", total="6640")]
        for refund, total in zip(ids, ("1000", "1000", "6640"), strict=True):
            self.report(refund=refund, amount_cents=total, failed_on="2026-12-28")
        for refund, sent in ((ids[2], 6640), (ids[0], 1000), (ids[1], 1000)):
            self.settle(sent, refund=refund, reference=f"DEKONT-{refund[-1]}")
        for row in self.refunds.failures.values():
            self.assertEqual((row["settled_cents"], row["settled_tax_cents"]), (row["amount_cents"], row["tax_cents"]))
        self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7199, []))

    def test_new_refund_with_less_tax_leaves_the_tax_owed(self):
        for part, owed, sent in ((7200, ("14.40", "14.40"), 1440), (3600, ("50.40", "14.40"), 5040)):
            with self.subTest(part):
                self.start()
                self.report()
                self.send(self.NEW, day=27, subtotal=str(part), tax="0", total=str(part))
                self.assertEqual(self.debts(), [owed])
                for wrong, tax in ((0, None), (sent - 2, 1438), (sent + 1, 1441), (sent + 1, 1440)):
                    with self.assertRaises(payments.InvalidRequest):
                        self.settle(wrong, tax=tax)
                self.settle(sent, tax=1440)
                row = self.refunds.failures[self.refund]
                self.assertEqual((row["settled_cents"], row["settled_tax_cents"]), (7200 - part, 1440))
                self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))
                self.assertEqual(self.document()["movements"][-1]["with_tax"], f"{(7200 - part + 1440) / 100:.2f}")

    def test_part_of_a_debt_needs_its_tax_typed(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27, subtotal="3600", tax="720", total="4320")
        with self.assertRaisesRegex(payments.InvalidRequest, "sent_tax_cents"):
            self.settle(4320)
        for sent, tax in ((8640, None), (5040, 720), (4320, 4321), (4320, "x"), (4320, -1), (4320, 0), (3600, 720), (4320, 700)):
            with self.subTest(sent=sent, tax=tax), self.assertRaises(payments.InvalidRequest):
                self.settle(sent, tax=tax)
        self.settle(4320, tax="720")
        self.assertEqual(self.invoice["refunded_cents"], 7200)

    def test_two_debts_and_a_new_refund_without_tax_close_in_any_order(self):
        second, new = "adj_" + "2" * 26, "adj_" + "3" * 26
        for part in (3600, 1800):
            rest = (3600 - part + 720, 720)
            for first in ("a", "b"):
                with self.subTest(part=part, first=first):
                    self.start(subtotal="3600", tax="720", total="4320")
                    a = self.refund
                    self.send(second, day=26, subtotal="3600", tax="720", total="4320")
                    self.report(refund=a, amount_cents="4320")
                    self.report(refund=second, amount_cents="4320", failed_on="2026-12-27")
                    self.send(new, day=28, subtotal=str(part), tax="0", total=str(part))
                    self.assertEqual(self.debts(), [(f"{(8640 - part) / 100:.2f}", "14.40")])
                    steps = [(a, *rest, "D-1"), (second, 4320, None, "D-2")]
                    for refund, sent, tax, reference in steps if first == "a" else steps[::-1]:
                        self.settle(sent, refund=refund, tax=tax, reference=reference)
                        self.assertLessEqual(self.invoice["refunded_cents"], 7200)
                    self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))

    def test_new_refund_with_more_tax_lowers_the_debt_by_its_own_tax(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27, subtotal="3600", tax="1440", total="5040")
        self.assertEqual(self.debts(), [("36.00", "0.00")])
        self.settle(3600, tax=0)
        self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))

    def test_failed_replacement_never_doubles_the_debt(self):
        self.start()
        self.report()
        self.send(self.NEW, day=26)
        self.report(refund=self.NEW, failed_on="2026-12-27")
        self.assertEqual(self.debts(), [("86.40", "14.40")])

    def test_tax_left_out_of_a_settled_replacement_stays_in_view(self):
        for part, tax, owed in (("7200", "1440", "14.40"), ("3600", "720", "50.40")):
            with self.subTest(part):
                self.start()
                self.report()
                total = str(int(part) + int(tax))
                self.send(self.NEW, day=26, subtotal=part, tax=tax, total=total)
                self.report(refund=self.NEW, amount_cents=total, failed_on="2026-12-27")
                self.settle(int(part), refund=self.NEW, tax=0)
                self.assertEqual(self.debts(), [(owed, "14.40")])
                self.settle(7200 - int(part) + 1440, tax=1440, reference="DEKONT-2")
                self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))

    def test_failed_replacement_without_tax_hides_no_tax(self):
        self.start()
        self.report()
        self.send(self.NEW, day=26, tax="0", total="7200")
        self.report(refund=self.NEW, amount_cents="7200", failed_on="2026-12-27")
        self.assertEqual(self.debts(), [("86.40", "14.40")])

    def test_unrelated_refund_never_hides_the_tax_of_the_rest(self):
        # 20 failed and was paid by hand. 30 went back well. 22 failed and a new refund carried 11 of it.
        ids = ["adj_" + n * 26 for n in "2345"]
        self.start(subtotal="2000", tax="400", total="2400")
        self.report(amount_cents="2400")
        self.settle(2400)
        self.send(ids[0], day=26, subtotal="3000", tax="600", total="3600")
        self.send(ids[1], day=26, subtotal="2200", tax="440", total="2640")
        self.report(refund=ids[1], amount_cents="2640", failed_on="2026-12-27")
        self.send(ids[2], day=28, subtotal="1100", tax="220", total="1320")
        self.assertEqual(self.debts(), [("13.20", "2.20")])

    def test_refund_of_an_unknown_tax_alone_shows_no_guess(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27, subtotal="0", tax="1440", total="9999")
        self.assertEqual(self.debts(), [("72.00", None)])

    def test_settlement_with_another_tax_is_no_repeat(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27, subtotal="3600", tax="0", total="3600")
        self.settle(5040, tax=1440)
        self.assertEqual(self.settle(5040, tax=1440)["status"], "duplicate")
        with self.assertRaisesRegex(payments.InvalidRequest, "daha önce kapatıldı"):
            self.settle(5040, tax=720)

    def send_failed(self, day, subtotal, tax, refund=None):
        total = str(int(subtotal) + int(tax))
        refund = self.send(refund, day=day, subtotal=subtotal, tax=tax, total=total)
        self.report(refund=refund, amount_cents=total, failed_on="2026-12-27")
        return refund

    def test_tax_is_left_to_a_person_when_many_records_hide_whose_it_is(self):
        ids = ["adj_" + n * 26 for n in "2345"]
        with self.subTest("tax alone came back, then one of two debts was paid"):
            self.start(subtotal="3600", tax="720", total="4320")
            self.report(amount_cents="4320", failed_on="2026-12-27")
            self.send_failed(26, "3600", "720", ids[0])
            self.send(ids[1], day=27, subtotal="0", tax="720", total="720")
            self.settle(3600, tax=0)
            self.assertEqual(self.debts(), [("36.00", None)])
        with self.subTest("a refund of the tax alone failed too"):
            self.start()
            self.report(failed_on="2026-12-27")
            self.send_failed(26, "0", "1440", ids[0])
            self.assertEqual(self.debts(), [("72.00", None)])
        with self.subTest("the tax was sent after its refund and failed"):
            self.start()
            self.report(failed_on="2026-12-27")
            self.send(ids[0], day=26, tax="0", total="7200")
            self.send_failed(27, "0", "1440", ids[1])
            self.assertEqual(self.debts(), [("0.00", None)])
        with self.subTest("a new refund next to failed ones with another tax rate"):
            self.start(subtotal="3600", tax="720", total="4320")
            self.report(amount_cents="4320", failed_on="2026-12-27")
            self.send_failed(26, "3600", "0", ids[0])
            self.send(ids[1], day=27, subtotal="3600", tax="720", total="4320")
            self.assertEqual(self.debts(), [("36.00", None)])

    def test_known_principal_is_kept_when_a_new_refund_hides_its_tax(self):
        self.start(subtotal="3400", tax="680", total="4080")
        a = self.send("adj_" + "2" * 26, day=26, subtotal="3600", tax="720", total="4320")
        self.report(refund=a, amount_cents="4320", failed_on="2026-12-27")
        self.send(self.NEW, day=28, subtotal="1800", tax=None)
        self.settle(2520, refund=a, tax=720)
        self.assertEqual(self.invoice["refunded_cents"], 3400 + 1800 + 1800)
        self.assertIsNone(self.invoice["month_released_at"])

    def test_quote_page_never_calls_a_payment_returned_while_its_tax_is_owed(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27, tax="0", total="7200")
        f = base.site(base.OWNER)
        f.db.rows.update({"Idpass Invoice": self.invoices.rows, "Idpass Refund": self.refunds.rows,
                          "Idpass Refund Failure": self.refunds.failures})
        quote = {"status": "valid", "organization": base.ORG, "quote_id": base.QUOTE, "total": "72.00"}
        self.assertEqual(base.quote_page.payment_panel(f, quote)["status"], "refund-owed")
        used = base.quote_page._payments
        with unittest.mock.patch.object(used, "open_debts", side_effect=RuntimeError("database busy")):
            self.assertEqual(base.quote_page.payment_panel(f, quote)["status"], "refund-owed")

    def test_another_refund_that_is_no_replacement_changes_no_debt(self):
        self.start(subtotal="3600", tax="720", total="4320")
        self.report(amount_cents="4320")
        self.send(self.NEW, day=27, subtotal="3600", tax="720", total="4320")
        self.assertEqual(self.debts(), [("43.20", "7.20")])
        self.settle(4320)
        self.assertEqual(self.invoice["refunded_cents"], 7200)

    def test_new_refund_with_unknown_tax_shows_no_guess(self):
        for part, owed, choices in (("7200", "0.00", ((0, 0), (1440, 1440))), ("3600", "36.00", ((4320, 720), (5040, 1440)))):
            for sent, tax in choices:
                with self.subTest(part=part, sent=sent):
                    self.start()
                    self.report()
                    self.send(self.NEW, day=27, subtotal=part, tax=None)
                    self.assertEqual(self.debts(), [(owed, None)])
                    for text in self.pages():
                        self.assertIn("vergi kısmını inceliyoruz", text)
                        self.assertEqual("Bu tutarı size" in text, owed != "0.00")
                        self.assertEqual("Bu tutar vergisizdir." in text, owed != "0.00")
                        self.assertEqual("Size borcumuz" in text, owed != "0.00")
                        for guess in ("14.40 USD vergi", "50.40", "43.20"):
                            self.assertNotIn(guess, text)
                    self.assertEqual(self.pages()[0].count("Bu iadenin vergisi kayıtta yok."), 1)
                    self.settle(sent, tax=tax)
                    self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))
                    self.assertNotIn("inceliyoruz", self.pages()[0])

    def test_refund_of_tax_alone_lowers_only_the_tax_debt(self):
        self.start()
        self.report()
        self.logged.clear()
        self.send(self.NEW, day=27, subtotal="0", tax="1440", total="1440")
        self.assertEqual((self.logged, self.invoice["refunded_cents"]), ([], 0))
        self.assertEqual(self.debts(), [("72.00", "0.00")])
        self.assertIn("İade (yalnız vergi): 14.40 USD", self.pages()[0])
        for wrong in (0, 7199):
            with self.subTest(wrong), self.assertRaises(payments.InvalidRequest):
                self.settle(wrong, tax=0)
        self.settle(7200, tax=0)
        self.assertEqual((self.invoice["refunded_cents"], self.debts()), (7200, []))

    def test_failed_refund_of_tax_alone_is_owed(self):
        self.start(subtotal="0", tax="1440", total="1440")
        self.report(amount_cents="1440")
        self.assertEqual(self.debts(), [("14.40", "14.40")])
        for text in self.pages():
            self.assertIn("Bu tutarın tamamı vergidir.", text)
        self.settle(1440)
        self.assertEqual((self.invoice["refunded_cents"], self.debts()), (0, []))
        self.assertNotIn(": 0.00 USD Vergi", self.pages()[0])

    def test_document_shows_what_reached_the_customer_with_tax(self):
        self.start()
        self.report()
        self.send(self.NEW, day=27)
        self.settle(0, reference=self.NEW)
        self.assertEqual(self.pages()[0].count("Vergi dahil: 86.40 USD"), 3)

    def test_paid_amount_on_the_quote_page_says_it_has_no_tax(self):
        html = self.page("idpass-quote", quote={"status": "x", "message": ""},
                         payment={"status": "paid", "total": "72.00", "currency": "USD", "invoice": "a"})
        self.assertIn("Ödenen tutar (vergisiz) 72.00 USD", html)

    def test_second_report_with_another_tax_is_refused(self):
        self.start(tax=None)
        self.report(amount_cents="8600", tax_cents="1400")
        with self.assertRaisesRegex(payments.InvalidRequest, "başka bir vergi"):
            self.report(tax_cents="1440")
        self.assertEqual(self.report(amount_cents="8600", tax_cents="1400")["status"], "duplicate")

    def test_unknown_tax_is_never_guessed(self):
        for totals in ({"tax": None}, {"tax": "x"}, {"tax": "1440", "total": "9999"}, {"tax": None, "total": "7200"}):
            with self.subTest(totals):
                self.start(**totals)
                self.assertEqual((self.logged, self.invoice["refunded_cents"]), (["refund-tax-unknown"], 7200))
                self.logged.clear()
                for changes in ({}, {"tax_cents": "1441"}, {"tax_cents": "x"}, {"amount_cents": "7200"}):
                    with self.assertRaisesRegex(payments.InvalidRequest, "[Vv]ergi"):
                        self.report(**changes)
                self.assertEqual((self.refunds.failures, self.logged), ({}, []))
                self.report(tax_cents="1440")
                self.assertEqual(self.debts(), [("86.40", "14.40")])

    def test_refund_kept_before_the_tax_field_has_no_known_tax(self):
        self.start()
        self.refunds.rows[self.refund].update(tax_cents=0, tax_known=0)
        with self.assertRaisesRegex(payments.InvalidRequest, "tax_cents"):
            self.report()

    def test_typed_tax_must_match_the_known_tax(self):
        self.start()
        with self.assertRaises(payments.InvalidRequest):
            self.report(tax_cents="1439")
        self.report(tax_cents="1440")

    def test_refund_without_tax_owes_none(self):
        self.start(tax="0", total="7200")
        self.report(amount_cents="7200")
        self.assertEqual((self.debts(), self.logged), ([("72.00", "0.00")], ["refund-failed"]))


if __name__ == "__main__":
    unittest.main()
