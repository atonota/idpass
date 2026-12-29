"""ID-P289 (IP-U09): the paid order has a sales document that only its own organization can open.

The document names the buyer, the signed lines, the total, the tax note (VAT excluded) and the price
version 2026-12. A member of another organization, a member without billing rights and an unpaid
invoice get the same refusal. Test data only.
"""

import importlib.util
import pathlib
import unittest
from datetime import timedelta
from types import SimpleNamespace

import jinja2

from control.idpass_cloud import payments
from control.tests import test_id_p350 as base
from control.tests.test_id_p292 import Refunds, refund_event, send

PAGE_DIR = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-invoice"
OTHER_OWNER = "baska@deneme.example"
OTHER_ORG = "ORG-BASKA"


class Access:
    """The owner and the member are in ORG-DENEME. Only the owner has billing rights there."""

    def member_organizations(self, user):
        return {base.OWNER: [base.ORG], base.MEMBER: [base.ORG], OTHER_OWNER: [OTHER_ORG]}.get(user, [])

    def can_view_billing(self, user, organization):
        return (user, organization) in ((base.OWNER, base.ORG), (OTHER_OWNER, OTHER_ORG))


class Organizations:
    def display_name(self, organization):
        return {base.ORG: "Deneme Kurum", OTHER_ORG: "Başka Kurum"}[organization]


def paid():
    invoices, entitlements, row = base.paid_invoice()
    base.deliver(base.event(row), invoices, entitlements)
    return invoices, invoices.rows[row["name"]]


def document(user, invoices, name, refunds=None):
    return payments.sales_document({"invoice": name}, session=base.Session(user), access=Access(),
                                   invoices=invoices, organizations=Organizations(),
                                   refunds=refunds if refunds is not None else Refunds())


def render(doc):
    env = jinja2.Environment(loader=jinja2.ChoiceLoader([
        jinja2.FileSystemLoader(str(PAGE_DIR)),
        jinja2.DictLoader({"templates/web.html": "{% block page_content %}{% endblock %}"}),
    ]), autoescape=True)
    env.globals["_"] = lambda text: text
    return env.get_template("index.html").render(doc=doc)


class SalesDocumentTest(unittest.TestCase):
    def test_owner_sees_buyer_amount_tax_and_price_version(self):
        invoices, invoice = paid()
        doc = document(base.OWNER, invoices, invoice["name"])
        self.assertEqual(doc["number"], "IDP-" + invoice["name"][:12].upper())
        self.assertEqual(doc["buyer"], {"organization": base.ORG, "name": "Deneme Kurum"})
        self.assertEqual([(line["kind"], line["amount"]) for line in doc["lines"]],
                         [("usage", "4.00"), ("branding", "19.00"), ("connections", "49.00")])
        self.assertEqual((doc["total"], doc["currency"], doc["tax"], doc["price_version"]),
                         ("72.00", "USD", "vat-excluded", "2026-12"))
        self.assertEqual(doc["movements"], [{"kind": "payment", "amount": "72.00", "at": invoice["paid_at"]}])
        self.assertEqual(doc["balance"], "72.00")

        html = render(doc)
        for text in ("Satış belgesi", "Deneme Kurum", "72.00 USD", "Bu bölümdeki tutarlara vergi dahil değildir.", "2026-12",
                     "Bu belge e-fatura yerine geçmez."):
            self.assertIn(text, html)

    def test_other_organization_member_and_unpaid_get_the_same_refusal(self):
        invoices, invoice = paid()
        for user in (OTHER_OWNER, base.MEMBER, "Guest"):
            with self.subTest(user), self.assertRaises((payments.PermissionDenied, payments.NotSignedIn)):
                document(user, invoices, invoice["name"])
        with self.assertRaisesRegex(payments.PermissionDenied, "Bu belgeyi açamazsınız"):
            document(OTHER_OWNER, invoices, invoice["name"])
        # An unknown or unpaid invoice answers exactly like a foreign one.
        with self.assertRaisesRegex(payments.PermissionDenied, "Bu belgeyi açamazsınız"):
            document(base.OWNER, invoices, "0" * 64)
        open_invoices = base.Invoices()
        base.start(invoices=open_invoices)
        (open_row,) = open_invoices.rows.values()
        with self.assertRaisesRegex(payments.PermissionDenied, "Bu belgeyi açamazsınız"):
            document(base.OWNER, open_invoices, open_row["name"])
        with self.assertRaises(payments.InvalidRequest):
            payments.sales_document({"invoice": invoice["name"], "organization": OTHER_ORG},
                                    session=base.Session(base.OWNER), access=Access(), invoices=invoices,
                                    organizations=Organizations(), refunds=Refunds())

    def test_refund_appears_once_in_the_movements(self):
        invoices, invoice = paid()
        refunds = Refunds()
        send(refund_event(), invoices, refunds)
        send(refund_event(), invoices, refunds)
        doc = document(base.OWNER, invoices, invoice["name"], refunds)
        self.assertEqual([m["kind"] for m in doc["movements"]], ["payment", "refund"])
        self.assertEqual(doc["movements"][1]["amount"], "72.00")
        self.assertEqual(doc["movements"][1]["refund"], "re_test_1")
        self.assertEqual((doc["refunded"], doc["balance"]), ("72.00", "0.00"))
        self.assertIn("İade", render(doc))


if __name__ == "__main__":
    unittest.main()
