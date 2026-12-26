"""ID-P356: the paid path with Paddle in the panel, from approval to refund and cancellation.

Stripe opens no live account for a Turkish company. Paddle is the merchant of record and pays the tax.
PaddleTestCheckout has the same interface as StripeTestCheckout. Paddle's sandbox answers come from
the made-up files in tests/fixtures/paddle-sandbox. No request reaches a real Paddle address.
"""

import copy
import hashlib
import hmac
import importlib.util
import json
import pathlib
import unittest
from datetime import UTC, timedelta
from types import SimpleNamespace

from control.idpass_cloud import payments
from control.tests import test_id_p292 as refunds_base
from control.tests import test_id_p350 as base

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / "tests/fixtures/paddle-sandbox"
API_KEY = "pdl_sdbx_apikey_" + "p356" * 8
LIVE_KEY = "pdl_live_apikey_" + "p356" * 8
HOOK_SECRET = "pdl_ntfset_" + "p356" * 8
CLIENT_TOKEN = "test_" + "p356" * 6
PAGE = "https://site.idpass.test/idpass-pay"
TXN = "txn_01jfp356sandbox00000000001"
NOW = base.NOW

CANCEL_DIR = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-cancel"
CANCEL_SPEC = importlib.util.spec_from_file_location("idpass_cancel_page_p356", CANCEL_DIR / "index.py")
cancel = importlib.util.module_from_spec(CANCEL_SPEC)
CANCEL_SPEC.loader.exec_module(cancel)


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class Reply:
    def __init__(self, status, body):
        self.status = status
        self._body = json.dumps(body).encode()

    def read(self, limit=-1):
        return self._body


class PaddleSandbox:
    """Stands in for sandbox-api.paddle.com. Answers from the fixture file and keeps every request."""

    def __init__(self, *, status=201, change=None, fail=False):
        self.calls = []
        self.status = status
        self.change = change
        self.fail = fail

    def __call__(self, request, timeout):
        body = json.loads(request.data)
        self.calls.append({"url": request.full_url, "method": request.get_method(), "timeout": timeout,
                           "headers": dict(request.header_items()), "body": body})
        if self.fail:
            raise OSError("network down")
        answer = fixture("transaction-created.json")
        # Paddle echoes the custom data and the amount the request sent.
        answer["data"]["custom_data"] = body["custom_data"]
        answer["data"]["items"][0]["price"]["unit_price"] = body["items"][0]["price"]["unit_price"]
        if self.change:
            self.change(answer["data"])
        return Reply(self.status, answer)


def provider(sandbox):
    return payments.PaddleTestCheckout(api_key=API_KEY, checkout_url=PAGE, opener=sandbox, clock=lambda: NOW)


class Invoices(base.Invoices):
    def find_by_checkout_session(self, session_id):
        for row in self.rows.values():
            if row.get("checkout_session") == session_id:
                return dict(row)
        return None


def start(user=base.OWNER, *, sandbox=None, invoices=None, entitlements=None, consents=None, quote=None):
    quote = quote or base.signed_quote()
    return payments.start_checkout(
        {"organization": base.ORG, "quote_id": quote["quote_id"]},
        session=base.Session(user), access=base.Access(), quotes=base.Quotes(quote),
        verifier=base.plan.HmacQuoteVerifier(base.KEY),
        consents=consents if consents is not None else base.Consents([base.consent(quote)]),
        invoices=invoices if invoices is not None else Invoices(),
        entitlements=entitlements if entitlements is not None else base.Entitlements(),
        provider=provider(sandbox if sandbox is not None else PaddleSandbox()), clock=lambda: NOW,
    )


def paddle_header(raw, *, secret=HOOK_SECRET, at=NOW):
    stamp = int(at.timestamp())
    signature = hmac.new(secret.encode(), f"{stamp}:".encode() + raw, hashlib.sha256).hexdigest()
    return f"ts={stamp};h1={signature}"


def paid_event(invoice, *, kind=None, subtotal=None, status=None, transaction=None, event_id=None, occurred=None):
    event = fixture("transaction-completed.json")
    data = event["data"]
    data["custom_data"]["idpass_invoice"] = invoice["name"]
    data["details"]["totals"]["subtotal"] = str(invoice["total_cents"] if subtotal is None else subtotal)
    if kind:
        event["event_type"] = kind
    if status:
        data["status"] = status
    if transaction:
        data["id"] = transaction
    if event_id:
        event["event_id"] = event_id
    if occurred:
        event["occurred_at"] = occurred.isoformat()
    return json.dumps(event).encode()


def refund_event(*, amount=7200, adjustment=None, status="approved", action="refund", event_id=None):
    event = fixture("adjustment-refund.json")
    data = event["data"]
    data["totals"]["subtotal"] = str(amount)
    data["status"], data["action"] = status, action
    if adjustment:
        data["id"] = adjustment
    if event_id:
        event["event_id"] = event_id
    return json.dumps(event).encode()


def deliver(raw, invoices, entitlements, *, header=None, at=NOW, log=None, refunds=None):
    return payments.apply_paddle_event(raw, header if header is not None else paddle_header(raw, at=at),
                                       secret=HOOK_SECRET, invoices=invoices, entitlements=entitlements,
                                       clock=lambda: at, log=log, refunds=refunds)


def opened():
    invoices, entitlements = Invoices(), base.Entitlements()
    start(invoices=invoices, entitlements=entitlements)
    (row,) = invoices.rows.values()
    return invoices, entitlements, row


class AcceptanceTest(unittest.TestCase):
    def test_a_customer_approves_and_pays_with_paddle_and_the_add_ons_open(self):
        """ID-P356-A: the payment goes to Paddle and the paid add-ons open."""
        sandbox, invoices, entitlements = PaddleSandbox(), Invoices(), base.Entitlements()
        answer = start(sandbox=sandbox, invoices=invoices, entitlements=entitlements)

        self.assertEqual(answer["status"], "created")
        self.assertEqual(answer["url"], f"{PAGE}?_ptxn={TXN}")
        (call,) = sandbox.calls
        self.assertEqual((call["method"], call["url"]), ("POST", "https://sandbox-api.paddle.com/transactions"))
        self.assertEqual(call["headers"]["Authorization"], f"Bearer {API_KEY}")
        price = call["body"]["items"][0]["price"]
        self.assertEqual(price["unit_price"], {"amount": "7200", "currency_code": "USD"})
        # The approved price excludes tax. Paddle adds the buyer's tax on top and pays it.
        self.assertEqual(price["tax_mode"], "external")
        (row,) = invoices.rows.values()
        self.assertEqual(call["body"]["custom_data"], {"idpass_invoice": row["name"]})
        self.assertEqual((row["status"], row["checkout_session"]), ("Open", TXN))
        self.assertEqual(entitlements.rows, {})

        result = deliver(paid_event(row), invoices, entitlements)
        self.assertEqual(result, {"status": "paid"})
        saved = invoices.rows[row["name"]]
        self.assertEqual((saved["status"], saved["payment_key"], saved["payment_intent"]), ("Paid", TXN, TXN))
        self.assertEqual({r["addon"]: r["monthly"] for r in entitlements.rows.values()},
                         {"branding": 1900, "connections": 4900})

    def test_b_full_refund_opens_a_refund_row_and_closes_the_add_ons(self):
        """ID-P356-B: a full Paddle refund keeps one refund row and ends the add-ons."""
        invoices, entitlements, row = opened()
        deliver(paid_event(row), invoices, entitlements)
        refunds = refunds_base.Refunds()
        later = NOW + timedelta(hours=2)

        self.assertEqual(deliver(refund_event(), invoices, entitlements, refunds=refunds, at=later),
                         {"status": "refunded"})
        (refund,) = refunds.rows.values()
        self.assertEqual((refund["name"], refund["invoice"], refund["amount_cents"], refund["payment_intent"]),
                         ("adj_01jfp356sandbox00000000001", row["name"], 7200, TXN))
        self.assertEqual(invoices.rows[row["name"]]["refunded_cents"], 7200)
        ends = {r["addon"]: r["period_end"] for r in entitlements.rows.values()}
        self.assertEqual(ends, {"branding": later.isoformat(), "connections": later.isoformat()})
        # The same refund sent again opens no second row.
        self.assertEqual(deliver(refund_event(event_id="evt_other"), invoices, entitlements, refunds=refunds, at=later),
                         {"status": "duplicate"})
        self.assertEqual(len(refunds.rows), 1)

    def test_c_notification_with_a_bad_signature_is_refused(self):
        """ID-P356-C: a notification whose signature does not match is refused and changes nothing."""
        invoices, entitlements, row = opened()
        raw = paid_event(row)
        cases = {
            "other-secret": paddle_header(raw, secret="pdl_ntfset_" + "x" * 32),
            "stale": paddle_header(raw, at=NOW - timedelta(minutes=6)),
            "changed-body": paddle_header(raw.replace(b"7200", b"0001")),
            "stripe-format": base.stripe_header(raw),
            "missing": "",
        }
        for name, header in cases.items():
            with self.subTest(name):
                self.assertEqual(deliver(raw, invoices, entitlements, header=header),
                                 {"status": "rejected", "reason": "bad-signature"})
        self.assertEqual(payments.handle_paddle_webhook(raw, "", secret=HOOK_SECRET, invoices=invoices,
                                                        entitlements=entitlements, clock=lambda: NOW),
                         (400, {"status": "rejected", "reason": "bad-signature"}))
        self.assertEqual(invoices.rows[row["name"]]["status"], "Open")
        self.assertEqual(entitlements.rows, {})


class PaddleCheckoutTest(unittest.TestCase):
    def test_live_key_and_foreign_page_are_refused(self):
        with self.assertRaises(TypeError):
            payments.PaddleTestCheckout(api_key=LIVE_KEY, checkout_url=PAGE, opener=PaddleSandbox())
        with self.assertRaises(TypeError):
            payments.PaddleTestCheckout(api_key=API_KEY, checkout_url="http://site.idpass.test/idpass-pay",
                                        opener=PaddleSandbox())
        self.assertEqual(provider(PaddleSandbox()).mode, "test")

    def test_bad_answers_are_refused(self):
        changes = {
            "other-page": lambda d: d["checkout"].update(url=f"https://evil.example/pay?_ptxn={TXN}"),
            "other-invoice": lambda d: d.update(custom_data={"idpass_invoice": "other"}),
            "bad-id": lambda d: d.update(id="cs_test_x"),
            "billed": lambda d: d.update(status="billed"),
        }
        for name, change in changes.items():
            with self.subTest(name), self.assertRaises(payments.CheckoutUnavailable):
                start(sandbox=PaddleSandbox(change=change))
        for sandbox in (PaddleSandbox(status=400), PaddleSandbox(fail=True)):
            with self.assertRaises(payments.CheckoutUnavailable):
                start(sandbox=sandbox)

    def test_retry_after_a_failure_and_a_second_click_open_one_page(self):
        invoices = Invoices()
        with self.assertRaises(payments.CheckoutUnavailable):
            start(invoices=invoices, sandbox=PaddleSandbox(fail=True))
        sandbox = PaddleSandbox()
        self.assertEqual(start(invoices=invoices, sandbox=sandbox)["status"], "created")
        self.assertEqual(start(invoices=invoices, sandbox=sandbox)["status"], "existing")
        self.assertEqual(len(sandbox.calls), 1)


class PaddleWebhookTest(unittest.TestCase):
    def test_same_payment_twice_is_one_charge_and_one_right(self):
        invoices, entitlements, row = opened()
        raw = paid_event(row)
        self.assertEqual(deliver(raw, invoices, entitlements), {"status": "paid"})
        self.assertEqual(deliver(raw, invoices, entitlements, at=NOW + timedelta(seconds=30)), {"status": "duplicate"})
        # Paddle sends transaction.paid and then transaction.completed for the same transaction.
        self.assertEqual(deliver(paid_event(row, kind="transaction.paid", status="paid", event_id="evt_2"),
                                 invoices, entitlements), {"status": "duplicate"})
        self.assertEqual(len(entitlements.rows), 2)

    def test_tax_is_paddles_and_the_net_amount_must_match(self):
        invoices, entitlements, row = opened()
        logged = []
        self.assertEqual(deliver(paid_event(row, subtotal=100), invoices, entitlements,
                                 log=lambda reason, details: logged.append(reason)),
                         {"status": "kept", "reason": "amount-mismatch"})
        self.assertEqual(deliver(paid_event(row, transaction="txn_01jfp356sandbox00000000009"), invoices,
                                 entitlements, log=lambda reason, details: logged.append(reason)),
                         {"status": "kept", "reason": "session-mismatch"})
        self.assertEqual(logged, ["amount-mismatch", "session-mismatch"])
        self.assertEqual(deliver(paid_event(row, status="billed"), invoices, entitlements), {"status": "ignored"})
        self.assertEqual(invoices.rows[row["name"]]["status"], "Open")

    def test_payment_after_the_page_closed_opens_no_right_and_is_logged(self):
        invoices, entitlements, row = opened()
        logged = []
        late = NOW + timedelta(days=1, minutes=1)
        answer = deliver(paid_event(row, occurred=late), invoices, entitlements, at=late,
                         log=lambda reason, details: logged.append((reason, details["paid_at"])))
        self.assertEqual(answer, {"status": "kept", "reason": "late-payment"})
        self.assertEqual(logged, [("late-payment", late.isoformat())])
        self.assertEqual((invoices.rows[row["name"]]["status"], entitlements.rows), ("Open", {}))
        # A notice of an in-time payment that arrives late still pays the invoice.
        self.assertEqual(deliver(paid_event(row), invoices, entitlements, at=late), {"status": "paid"})

    def test_partial_refund_keeps_the_add_ons(self):
        invoices, entitlements, row = opened()
        deliver(paid_event(row), invoices, entitlements)
        refunds = refunds_base.Refunds()
        self.assertEqual(deliver(refund_event(amount=1900), invoices, entitlements, refunds=refunds),
                         {"status": "refunded"})
        self.assertTrue(all(r["period_end"] == row_end(invoices, row) for r in entitlements.rows.values()))
        self.assertEqual(deliver(refund_event(status="pending_approval", adjustment="adj_01jfp356sandbox00000000002"),
                                 invoices, entitlements, refunds=refunds), {"status": "ignored"})
        self.assertEqual(deliver(refund_event(action="credit", adjustment="adj_01jfp356sandbox00000000003"),
                                 invoices, entitlements, refunds=refunds), {"status": "ignored"})
        # A credit without money moving back is answered 200, so Paddle does not send it again.
        self.assertEqual(deliver(refund_event(amount=0, action="credit"), invoices, entitlements, refunds=refunds),
                         {"status": "ignored"})


def row_end(invoices, row):
    return invoices.rows[row["name"]]["period_end"]


def frappe_conf(**conf):
    return SimpleNamespace(conf=conf, utils=SimpleNamespace(get_url=lambda path: f"https://site.idpass.test{path}"))


class ProviderSettingTest(unittest.TestCase):
    def test_provider_comes_from_the_setting_and_stripe_stays(self):
        stripe = payments.provider_from_frappe(frappe_conf(idpass_stripe_secret_key=base.TEST_KEY))
        self.assertIsInstance(stripe, payments.StripeTestCheckout)
        paddle = payments.provider_from_frappe(frappe_conf(idpass_payment_provider="paddle",
                                                           idpass_paddle_api_key=API_KEY))
        self.assertIsInstance(paddle, payments.PaddleTestCheckout)
        with self.assertRaises(payments.CheckoutUnavailable):
            payments.provider_from_frappe(frappe_conf(idpass_payment_provider="paddle",
                                                      idpass_paddle_api_key=LIVE_KEY))
        with self.assertRaises(payments.CheckoutUnavailable):
            payments.provider_from_frappe(frappe_conf(idpass_payment_provider="other"))


class PaddlePayPageTest(unittest.TestCase):
    def page(self, user, invoices, transaction=TXN, token=CLIENT_TOKEN, at=NOW):
        return payments.paddle_checkout_page(
            {"_ptxn": transaction}, session=base.Session(user), access=base.Access(), invoices=invoices,
            client_token=token, success_url="https://site.idpass.test/idpass-quote?payment=done",
            cancel_url="https://site.idpass.test/idpass-quote?payment=cancelled", clock=lambda: at)

    def test_only_the_owner_opens_the_form_of_an_open_invoice(self):
        invoices, entitlements, row = opened()
        page = self.page(base.OWNER, invoices)
        self.assertEqual((page["environment"], page["transaction"], page["token"]), ("sandbox", TXN, CLIENT_TOKEN))
        for user, transaction in ((base.MEMBER, TXN), (base.OWNER, "txn_01jfp356sandbox00000000009"),
                                  (base.OWNER, "cs_test_x")):
            with self.subTest(user=user, transaction=transaction), self.assertRaises(payments.PermissionDenied):
                self.page(user, invoices, transaction)
        with self.assertRaises(payments.CheckoutUnavailable):
            self.page(base.OWNER, invoices, token="live_" + "x" * 20)
        # Paddle has no page expiry. The panel closes the page when the quote's payment time ends.
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "süresi doldu"):
            self.page(base.OWNER, invoices, at=NOW + timedelta(days=1))
        deliver(paid_event(row), invoices, entitlements)
        with self.assertRaises(payments.PermissionDenied):
            self.page(base.OWNER, invoices)


PAY_DIR = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-pay"
PAY_SPEC = importlib.util.spec_from_file_location("idpass_pay_page_p356", PAY_DIR / "index.py")
pay_page = importlib.util.module_from_spec(PAY_SPEC)
PAY_SPEC.loader.exec_module(pay_page)


class PayPageRenderTest(unittest.TestCase):
    """/idpass-pay hands Paddle.js only the public token and the transaction. It has no form of its own."""

    def test_page_carries_the_transaction_and_loads_paddle_js(self):
        import jinja2

        invoices, _, row = opened()
        f = base.site(base.OWNER)
        f.db.rows["Idpass Invoice"] = {row["name"]: invoices.rows[row["name"]]}
        f.conf = {payments.PADDLE_CLIENT_TOKEN_SETTING: CLIENT_TOKEN}
        f.utils = SimpleNamespace(get_url=lambda path: f"https://site.idpass.test{path}")
        f.form_dict = {"_ptxn": TXN, "cmd": "ignored"}
        context = pay_page.checkout_context(f, clock=lambda: NOW)
        env = jinja2.Environment(loader=jinja2.ChoiceLoader([
            jinja2.FileSystemLoader(str(PAY_DIR)),
            jinja2.DictLoader({"templates/web.html": "{% block page_content %}{% endblock %}"}),
        ]), autoescape=True)
        env.globals["_"] = lambda text: text
        html = env.get_template("index.html").render(paddle=context)
        self.assertIn(f'data-transaction="{TXN}"', html)
        self.assertIn('data-environment="sandbox"', html)
        self.assertIn('data-success="https://site.idpass.test/idpass-quote?payment=done"', html)
        self.assertIn('<script src="https://cdn.paddle.com/paddle/v2/paddle.js"></script>', html)
        self.assertNotIn("<form", html)
        self.assertNotIn(API_KEY, html)
        f.session.user = base.MEMBER
        # Another test may load the app as idpass_cloud. The page raises the error of the module it loaded.
        with self.assertRaises(pay_page._payments.PermissionDenied):
            pay_page.checkout_context(f, clock=lambda: NOW)


class PaidPathFlowTest(unittest.TestCase):
    """IP-F04 with Paddle: quote, approval, payment, invoice, refund and cancellation in 20 steps."""

    def test_twenty_steps(self):
        steps = []

        def step(text, ok):
            steps.append(text)
            self.assertTrue(ok, f"{len(steps)}. adım: {text}")

        quote = base.signed_quote()
        settings = frappe_conf(idpass_payment_provider="paddle", idpass_paddle_api_key=API_KEY)
        step("Ayar Paddle sağlayıcısını seçer",
             isinstance(payments.provider_from_frappe(settings), payments.PaddleTestCheckout))
        step("Ayar yoksa Stripe kalır", isinstance(payments.provider_from_frappe(
            frappe_conf(idpass_stripe_secret_key=base.TEST_KEY)), payments.StripeTestCheckout))
        state = PaidStates(quote)
        step("Sahip önce onay düğmesini görür", state.of(base.OWNER)["status"] == "approve")
        step("Üye ödeme düğmesi görmez", state.of(base.MEMBER)["status"] == "owner-only")

        sandbox, invoices, entitlements = PaddleSandbox(), Invoices(), base.Entitlements()
        with self.assertRaises(payments.NotApproved):
            start(sandbox=sandbox, invoices=invoices, consents=base.Consents())
        step("Onaysız ödeme başlamaz", sandbox.calls == [] and invoices.rows == {})
        with self.assertRaises(payments.PermissionDenied):
            start(base.MEMBER, sandbox=sandbox, invoices=invoices)
        step("Üye ödeme başlatamaz", sandbox.calls == [])
        step("Sahip onaylayınca ödeme düğmesi görünür", state.of(base.OWNER, consent=base.consent(quote))["status"] == "pay")

        first = start(sandbox=sandbox, invoices=invoices, entitlements=entitlements)
        step("Ödeme Paddle deneme ortamına gider",
             first["status"] == "created" and sandbox.calls[0]["url"] == "https://sandbox-api.paddle.com/transactions")
        step("Paddle'a onaylı tutar gider",
             sandbox.calls[0]["body"]["items"][0]["price"]["unit_price"]["amount"] == "7200")
        (row,) = invoices.rows.values()
        step("Fatura açık ve Paddle işlemine bağlı", (row["status"], row["checkout_session"]) == ("Open", TXN))
        second = start(sandbox=sandbox, invoices=invoices, entitlements=entitlements)
        step("İkinci tıklama aynı sayfayı verir", second["url"] == first["url"] and len(sandbox.calls) == 1)
        page = PaddlePayPageTest.page(None, base.OWNER, invoices)
        step("Ödeme sayfası sahibe Paddle formunu açar", page["transaction"] == TXN)
        step("Teklif sayfası ödemeyi bekler",
             state.of(base.OWNER, consent=base.consent(quote), invoice=invoices.rows[row["name"]])["status"] == "waiting")

        step("İmzalı ödeme bildirimi faturayı öder", deliver(paid_event(row), invoices, entitlements) == {"status": "paid"})
        step("Aynı bildirim ikinci tahsilat yazmaz",
             deliver(paid_event(row), invoices, entitlements) == {"status": "duplicate"})
        step("Ek hizmetler bir kez açılır", sorted(r["addon"] for r in entitlements.rows.values()) == ["branding", "connections"])
        paid = invoices.rows[row["name"]]
        step("Teklif sayfası ödenen faturayı gösterir",
             state.of(base.OWNER, consent=base.consent(quote), invoice=paid)["status"] == "paid")

        site = CancelSite(paid)
        before = site.page()
        done = cancel.cancel_addon({"addon": "branding"}, subscriptions=cancel.FrappeSubscriptions(site.f, posting=True),
                                   clock=lambda: NOW, **site.wiring)
        after = site.page()
        step("İptal edilen ek hizmet sonraki faturadan çıkar",
             done["created"] and before["next_total"] == 6800 and after["next_total"] == 4900)

        refunds = refunds_base.Refunds()
        later = NOW + timedelta(hours=3)
        partial = deliver(refund_event(amount=1900, adjustment="adj_01jfp356sandbox00000000004"), invoices,
                          entitlements, refunds=refunds, at=later)
        step("Kısmi iade ek hizmetleri açık bırakır",
             partial == {"status": "refunded"} and all(r["period_end"] == paid["period_end"] for r in entitlements.rows.values()))
        rest = deliver(refund_event(amount=5300), invoices, entitlements, refunds=refunds, at=later)
        step("Kalan iade tam iade olur ve ek hizmetleri kapatır",
             rest == {"status": "refunded"} and all(r["period_end"] == later.isoformat() for r in entitlements.rows.values()))

        self.assertEqual(len(steps), 20)


class PaidStates:
    def __init__(self, quote):
        self.quote = quote

    def of(self, user, *, consent=None, invoice=None):
        shown = base.plan.monthly_quote({"organization": base.ORG}, session=base.Session(user), access=SimpleNamespace(
            member_organizations=lambda u: [base.ORG], can_view_billing=lambda u, o: True),
            store=base.Quotes(self.quote), verifier=base.plan.HmacQuoteVerifier(base.KEY), clock=lambda: NOW)
        return payments.payment_state(shown, user=user, is_owner=user == base.OWNER, consent=consent,
                                      invoice=invoice, now=NOW)


class CancelSite:
    """The cancel page over the add-on rows that the Paddle payment opened."""

    def __init__(self, invoice):
        self.f = base.site(base.OWNER)
        row = copy.deepcopy(invoice)
        # The cancel page drops periods that ended on the real clock, so the period ends after it.
        row["period_end"] = (base.datetime.now(UTC) + timedelta(days=31)).replace(microsecond=0).isoformat()
        payments.FrappeEntitlements(self.f).ensure(row)
        self.wiring = {"session": cancel.FrappeSessionUser(self.f), "owners": cancel.FrappeOwners(self.f)}

    def page(self):
        return cancel.cancel_page({}, subscriptions=cancel.FrappeSubscriptions(self.f, posting=False),
                                  clock=lambda: NOW, **self.wiring)


if __name__ == "__main__":
    unittest.main()
