"""ID-P359: payments.py is split by responsibility. Its names, endpoints and answers stay the same.

payment_rules.py keeps settings, errors and invoice checks. payment_providers.py keeps the Stripe and
Paddle adapters. payment_events.py keeps the signed notifications. payments.py keeps checkout, the
Frappe stores and the Frappe endpoints, and still exposes every earlier name.
"""

import json
import pathlib
import unittest

from control.idpass_cloud import payment_events, payment_providers, payment_rules, payments, plan
from control.tests import test_id_p350 as base

PACKAGE = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud"
MAX_LINES = 999
ORG_B = "ORG-DIGER"
OWNER_B = "sahip@diger.example"

# Every top-level name of payments.py before the split.
NAMES = """
ADDONS ADDON_DOCTYPE ALLOWED_FIELDS BACKEND_ERRORS CENT_FIELDS CHARGE CHECKOUT_MAX CHECKOUT_MIN
CheckoutUnavailable FrappeConsents FrappeEntitlements FrappeInvoices FrappeOrganizations FrappeRefunds
INVOICE_DOCTYPE INVOICE_FIELDS InvalidRequest LINE_KINDS LOGGED MAX_BODY_BYTES NotApproved NotSignedIn OPEN
PADDLE_ADJUSTMENT PADDLE_CLIENT_TOKEN PADDLE_CLIENT_TOKEN_SETTING PADDLE_KEY_SETTING PADDLE_PAID_EVENTS
PADDLE_PAID_STATUSES PADDLE_REFUND_EVENTS PADDLE_SANDBOX_API PADDLE_SANDBOX_KEY PADDLE_TRANSACTION
PADDLE_WEBHOOK_SECRET PADDLE_WEBHOOK_SECRET_SETTING PAID PAID_EVENTS PAYMENT_INTENT PLAN PRICE_VERSION PROVIDERS
PROVIDER_SETTING PaddleTestCheckout PaymentError PermissionDenied REFUND REFUND_DOCTYPE REFUND_EVENTS
REFUND_FIELDS SECRET_KEY_SETTING SEGMENT SIGNATURE_TOLERANCE StripeTestCheckout TEST_KEY TEST_SESSION
WEBHOOK_SECRET WEBHOOK_SECRET_SETTING _NoRedirect _apply_paddle_refund _apply_refund _cents _clean_invoice
_close_if_refunded _close_refunded _covers_month _https _keep_payment _keep_refund _log _moment_text
_organization _post _require_frappe _result _segment _setting add_month addon_lines apply_paddle_event
apply_stripe_event fully_refunded handle_paddle_webhook handle_webhook invoice_name paddle_checkout_page
paddle_webhook payment_state provider_from_frappe provider_setting reconcile reconcile_payment sales_document
start start_checkout stripe_from_frappe stripe_webhook verify_paddle_signature verify_stripe_signature
""".split()


class TwoOrganizations:
    """Two companies. Each owner owns only its own company. base.MEMBER is a plain member of ORG."""

    def member_organizations(self, user):
        return {base.OWNER: [base.ORG], base.MEMBER: [base.ORG], OWNER_B: [ORG_B]}.get(user, [])

    def is_owner(self, user, organization):
        return (user, organization) in ((base.OWNER, base.ORG), (OWNER_B, ORG_B))


def checkout(user, organization):
    quote = base.signed_quote()
    stripe, invoices = base.Stripe(), base.Invoices()
    run = lambda: payments.start_checkout(  # noqa: E731 - one call, read twice below
        {"organization": organization, "quote_id": quote["quote_id"]},
        session=base.Session(user), access=TwoOrganizations(), quotes=base.Quotes(quote),
        verifier=plan.HmacQuoteVerifier(base.KEY), consents=base.Consents([base.consent(quote)]),
        invoices=invoices, entitlements=base.Entitlements(), provider=base.provider(stripe),
        clock=lambda: base.NOW)
    return run, stripe, invoices


class SplitTest(unittest.TestCase):
    def test_payment_files_stay_under_999_lines(self):
        files = sorted(PACKAGE.glob("payment*.py"))
        self.assertEqual([f.name for f in files],
                         ["payment_events.py", "payment_providers.py", "payment_rules.py", "payments.py"])
        for path in files:
            with self.subTest(path.name):
                self.assertLessEqual(len(path.read_text(encoding="utf-8").splitlines()), MAX_LINES)

    def test_payments_keeps_every_earlier_name_and_endpoint(self):
        missing = [name for name in NAMES if not hasattr(payments, name)]
        self.assertEqual(missing, [])
        # The moved code is the same object, so an import from payments and one from its part agree.
        self.assertIs(payments.PermissionDenied, payment_rules.PermissionDenied)
        self.assertIs(payments.StripeTestCheckout, payment_providers.StripeTestCheckout)
        self.assertIs(payments.apply_stripe_event, payment_events.apply_stripe_event)
        self.assertIs(payment_events.BACKEND_ERRORS, payments.BACKEND_ERRORS)
        # Frappe calls idpass_cloud.payments.<name>. The endpoints stay in payments.py.
        for name in ("start", "stripe_webhook", "paddle_webhook", "reconcile"):
            self.assertEqual(getattr(payments, name).__module__, payments.__name__)


class CallerTest(unittest.TestCase):
    def test_owner_pays_only_for_own_company_and_member_is_refused(self):
        run, stripe, invoices = checkout(base.OWNER, base.ORG)
        self.assertEqual(run()["status"], "created")
        self.assertEqual(len(stripe.calls), 1)
        for user, organization in ((OWNER_B, base.ORG), (base.OWNER, ORG_B), (base.MEMBER, base.ORG)):
            with self.subTest(user=user, organization=organization):
                run, stripe, invoices = checkout(user, organization)
                with self.assertRaises(payments.PermissionDenied):
                    run()
                self.assertEqual((stripe.calls, invoices.rows), ([], {}))

    def test_signed_notification_still_pays_once_through_payments(self):
        invoices, entitlements, row = base.paid_invoice()
        raw = base.event(row)
        answers = [payments.handle_webhook(raw, base.stripe_header(raw), secret=base.HOOK_SECRET,
                                           invoices=invoices, entitlements=entitlements,
                                           clock=lambda: base.NOW)[0] for _ in range(2)]
        self.assertEqual(answers, [200, 200])
        self.assertEqual(invoices.rows[row["name"]]["status"], payments.PAID)
        self.assertEqual(len(entitlements.rows), 2)
        forged = json.dumps({**json.loads(raw), "id": "evt_test_forged"}).encode()
        status, result = payments.handle_webhook(forged, base.stripe_header(raw), secret=base.HOOK_SECRET,
                                                 invoices=invoices, entitlements=entitlements,
                                                 clock=lambda: base.NOW)
        self.assertEqual((status, result["status"]), (400, "rejected"))


if __name__ == "__main__":
    unittest.main()
