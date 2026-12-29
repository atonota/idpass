"""ID-P350 (IP-F04): the paid customer path in the panel, from approval to cancellation.

The owner approves the signed quote. The panel opens a Stripe test payment page. Stripe's signed
notification is kept as one payment and one add-on right. A repeated notification writes no second
charge. A cancelled add-on leaves the next invoice. Only test keys and made-up data are used.
"""

import hashlib
import hmac
import importlib.util
import io
import json
import pathlib
import unittest
import urllib.parse
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from control.idpass_cloud import payments
from control.idpass_cloud import plan

ROOT = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-cancel"
SPEC = importlib.util.spec_from_file_location("idpass_cancel_page_p350", ROOT / "index.py")
cancel = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cancel)

KEY = b"p350-quote-signing-key-for-tests-only-000"
TEST_KEY = "sk_test_" + "P350" * 6
LIVE_KEY = "sk_live_" + "P350" * 6
HOOK_SECRET = "whsec_" + "p350" * 8
OWNER = "sahip@deneme.example"
MEMBER = "uye@deneme.example"
ORG = "ORG-DENEME"
QUOTE = "TEKLIF-P350-1"
NOW = datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
SUCCESS = "https://site.idpass.test/idpass-quote?payment=done"
CANCELLED = "https://site.idpass.test/idpass-quote?payment=cancelled"


def signed_quote(quote_id=QUOTE, *, usage=400, branding=1900, connections=4900, expires=NOW + timedelta(days=1)):
    record = {
        "quote_id": quote_id, "organization": ORG, "currency": "USD", "usage_cents": usage,
        "branding_cents": branding, "connection_cents": connections,
        "total_cents": usage + branding + connections,
        "issued_at": (NOW - timedelta(hours=1)).isoformat(), "expires_at": expires.isoformat(),
    }
    record["signature"] = hmac.new(KEY, plan.canonical_quote(record), hashlib.sha256).hexdigest()
    return record


class Session:
    def __init__(self, user):
        self.user = user

    def current_user(self):
        return self.user


class Access:
    def member_organizations(self, user):
        return [ORG] if user in (OWNER, MEMBER) else []

    def is_owner(self, user, organization):
        return user == OWNER and organization == ORG


class Quotes:
    def __init__(self, record):
        self.record = record

    def latest_quote(self, organization):
        return dict(self.record) if self.record and organization == ORG else None


class Consents:
    def __init__(self, rows=()):
        self.rows = {(row["organization"], row["quote_id"]): row for row in rows}

    def read(self, organization, quote_id):
        row = self.rows.get((organization, quote_id))
        return dict(row) if row else None


def consent(quote=None, user=OWNER):
    quote = quote or signed_quote()
    return {"organization": ORG, "quote_id": quote["quote_id"], "currency": "USD",
            "total_cents": quote["total_cents"], "accepted_by": user,
            "accepted_at": (NOW - timedelta(minutes=5)).isoformat()}


class Invoices:
    """One row per invoice name, like the Frappe primary key."""

    def __init__(self):
        self.rows = {}
        self.marks = []
        self.locks = []
        self.locked_reads = 0

    def open_once(self, row):
        if row["name"] in self.rows:
            return {"created": False, "invoice": dict(self.rows[row["name"]])}
        self.rows[row["name"]] = dict(row)
        return {"created": True, "invoice": dict(row)}

    def read(self, name, *, for_update=False):
        self.locked_reads += for_update
        row = self.rows.get(name)
        return dict(row) if row else None

    def find_by_payment_intent(self, payment_intent, *, for_update=False):
        for row in self.rows.values():
            if row.get("payment_intent") == payment_intent:
                return dict(row)
        return None

    def set_refunded(self, name, cents):
        self.rows[name]["refunded_cents"] = cents

    def release_month(self, name, at):
        self.rows[name]["month_released_at"] = at

    def lock_organization(self, organization):
        self.locks.append(organization)

    def for_organization(self, organization):
        return [dict(row) for row in self.rows.values() if row["organization"] == organization]

    def save_session(self, name, session_id, url, expires_at):
        row = self.rows[name]
        if row["checkout_session"] is not None:
            return False
        row.update(checkout_session=session_id, checkout_url=url, checkout_expires_at=expires_at)
        return True

    def mark_paid(self, name, payment_key, paid_at, period_end, payment_intent=None):
        row = self.rows[name]
        self.marks.append(name)
        if row["status"] != "Open":
            return False
        row.update(status="Paid", payment_key=payment_key, paid_at=paid_at, period_end=period_end,
                   payment_intent=payment_intent)
        return True



class Entitlements:
    def __init__(self, active=False, cancelled=()):
        self.active = active
        self.cancelled = set(cancelled)
        self.rows = {}

    def active_period(self, organization, now):
        return self.active

    def cancelled_addons(self, organization):
        return set(self.cancelled)

    def ensure(self, invoice):
        created = []
        for addon, monthly in payments.addon_lines(invoice):
            name = f"{invoice['name']}-{addon}"
            if name not in self.rows:
                self.rows[name] = {"organization": invoice["organization"], "addon": addon, "monthly": monthly,
                                   "period_end": invoice["period_end"], "invoice": invoice["name"]}
                created.append(name)
        return created

    def close_for_invoice(self, invoice, now):
        closed = []
        for name, row in sorted(self.rows.items()):
            if row["invoice"] == invoice and datetime.fromisoformat(row["period_end"]) > now:
                row["period_end"] = now.astimezone(UTC).replace(microsecond=0).isoformat()
                closed.append(name)
        return closed


class Response:
    def __init__(self, status, body):
        self.status = status
        self._body = json.dumps(body).encode()

    def read(self, limit=-1):
        return self._body


class Stripe:
    """Stands in for api.stripe.com. Keeps every request it received."""

    def __init__(self, *, session_id="cs_test_a1P350", url="https://checkout.stripe.com/c/pay/cs_test_a1P350",
                 livemode=False, status=200, fail=False):
        self.calls = []
        self.answer = {"id": session_id, "url": url, "livemode": livemode, "expires_at": int((NOW + timedelta(hours=24)).timestamp())}
        self.status = status
        self.fail = fail

    def __call__(self, request, timeout):
        self.calls.append({"url": request.full_url, "method": request.get_method(), "timeout": timeout,
                           "headers": dict(request.header_items()),
                           "form": urllib.parse.parse_qsl(request.data.decode(), keep_blank_values=True)
                           if request.data else []})
        if self.fail:
            raise OSError("network down")
        return Response(self.status, self.answer)


def provider(stripe):
    return payments.StripeTestCheckout(secret_key=TEST_KEY, success_url=SUCCESS, cancel_url=CANCELLED, opener=stripe)


def start(user=OWNER, *, quote=None, consents=None, invoices=None, entitlements=None, stripe=None, body=None, at=NOW):
    quote = quote or signed_quote()
    return payments.start_checkout(
        body if body is not None else {"organization": ORG, "quote_id": quote["quote_id"]},
        session=Session(user), access=Access(), quotes=Quotes(quote), verifier=plan.HmacQuoteVerifier(KEY),
        consents=consents if consents is not None else Consents([consent(quote)]),
        invoices=invoices if invoices is not None else Invoices(),
        entitlements=entitlements if entitlements is not None else Entitlements(),
        provider=provider(stripe if stripe is not None else Stripe()), clock=lambda: at,
    )


def stripe_header(raw, *, secret=HOOK_SECRET, at=NOW):
    stamp = int(at.timestamp())
    signature = hmac.new(secret.encode(), f"{stamp}.".encode() + raw, hashlib.sha256).hexdigest()
    return f"t={stamp},v1={signature}"


def event(invoice, *, kind="checkout.session.completed", livemode=False, amount=None, paid="paid",
          session_id=None, event_id="evt_test_1"):
    session = {
        "id": session_id or invoice["checkout_session"], "object": "checkout.session",
        "client_reference_id": invoice["name"], "amount_total": invoice["total_cents"] if amount is None else amount,
        "currency": "usd", "payment_status": paid, "livemode": livemode, "payment_intent": "pi_test_1",
    }
    return json.dumps({"id": event_id, "object": "event", "type": kind, "livemode": livemode,
                       "data": {"object": session}}).encode()


def deliver(raw, invoices, entitlements, *, header=None, at=NOW, log=None, refunds=None):
    return payments.apply_stripe_event(raw, header if header is not None else stripe_header(raw, at=at),
                                       secret=HOOK_SECRET, invoices=invoices, entitlements=entitlements,
                                       clock=lambda: at, log=log, refunds=refunds)


def paid_invoice():
    invoices, entitlements = Invoices(), Entitlements()
    start(invoices=invoices, entitlements=entitlements)
    (row,) = invoices.rows.values()
    return invoices, entitlements, row


class StripeTestCheckoutTest(unittest.TestCase):
    def test_live_key_is_refused(self):
        with self.assertRaises(TypeError):
            payments.StripeTestCheckout(secret_key=LIVE_KEY, success_url=SUCCESS, cancel_url=CANCELLED, opener=Stripe())

    def test_return_address_must_be_https(self):
        with self.assertRaises(TypeError):
            payments.StripeTestCheckout(secret_key=TEST_KEY, success_url="http://site.idpass.test/x",
                                        cancel_url=CANCELLED, opener=Stripe())

    def test_request_carries_the_amount_and_one_idempotency_key(self):
        stripe = Stripe()
        session = provider(stripe).create_session(order_id="inv-1", plan="monthly", amount=7200, currency="USD",
                                                  idempotency_key="idpass-checkout-inv-1")
        self.assertEqual(session["id"], "cs_test_a1P350")
        self.assertTrue(session["url"].startswith("https://checkout.stripe.com/"))
        (call,) = stripe.calls
        self.assertEqual(call["url"], "https://api.stripe.com/v1/checkout/sessions")
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["headers"]["Authorization"], f"Bearer {TEST_KEY}")
        self.assertEqual(call["headers"]["Idempotency-key"], "idpass-checkout-inv-1")
        self.assertEqual(dict(call["form"]), {
            "mode": "payment", "client_reference_id": "inv-1", "success_url": SUCCESS, "cancel_url": CANCELLED,
            "line_items[0][quantity]": "1", "line_items[0][price_data][currency]": "usd",
            "line_items[0][price_data][unit_amount]": "7200",
            "line_items[0][price_data][product_data][name]": "idpass monthly",
            # The customer pays the approved USD price. Stripe must not convert it to another currency.
            "adaptive_pricing[enabled]": "false",
        })

    def test_live_or_foreign_session_is_refused(self):
        for stripe in (Stripe(session_id="cs_live_a1"), Stripe(livemode=True),
                       Stripe(url="https://evil.example/pay"), Stripe(status=402)):
            with self.subTest(answer=stripe.answer, status=stripe.status), self.assertRaises(payments.CheckoutUnavailable):
                provider(stripe).create_session(order_id="inv-1", plan="monthly", amount=7200, currency="USD",
                                                idempotency_key="idpass-checkout-inv-1")


class StartCheckoutTest(unittest.TestCase):
    def test_owner_with_approval_gets_one_payment_page(self):
        stripe, invoices = Stripe(), Invoices()
        first = start(invoices=invoices, stripe=stripe)
        second = start(invoices=invoices, stripe=stripe)

        self.assertEqual(first["status"], "created")
        self.assertEqual(second["status"], "existing")
        self.assertEqual(first["url"], second["url"])
        self.assertEqual(len(stripe.calls), 1)
        (row,) = invoices.rows.values()
        self.assertEqual(row["name"], payments.invoice_name(ORG, QUOTE))
        self.assertEqual((row["status"], row["total_cents"], row["currency"]), ("Open", 7200, "USD"))
        self.assertEqual((row["usage_cents"], row["branding_cents"], row["connection_cents"]), (400, 1900, 4900))
        self.assertEqual(row["checkout_session"], "cs_test_a1P350")
        form = dict(stripe.calls[0]["form"])
        self.assertEqual(form["line_items[0][price_data][unit_amount]"], "7200")
        self.assertEqual(form["client_reference_id"], row["name"])
        self.assertEqual(stripe.calls[0]["headers"]["Idempotency-key"], f"idpass-checkout-{row['name']}")

    def test_no_payment_page_without_owner_approval(self):
        stripe, invoices = Stripe(), Invoices()
        with self.assertRaises(payments.NotApproved):
            start(consents=Consents(), invoices=invoices, stripe=stripe)
        # An approval of another total, for example an older quote, does not count.
        old = consent({**signed_quote(), "total_cents": 5000})
        with self.assertRaises(payments.NotApproved):
            start(consents=Consents([old]), invoices=invoices, stripe=stripe)
        self.assertEqual((stripe.calls, invoices.rows), ([], {}))

    def test_member_who_is_not_owner_cannot_pay(self):
        stripe, invoices = Stripe(), Invoices()
        with self.assertRaises(payments.PermissionDenied):
            start(MEMBER, invoices=invoices, stripe=stripe)
        self.assertEqual((stripe.calls, invoices.rows), ([], {}))

    def test_expired_or_other_quote_opens_no_page(self):
        stripe = Stripe()
        expired = signed_quote(expires=NOW - timedelta(minutes=1))
        with self.assertRaises(payments.NotApproved):
            start(quote=expired, consents=Consents([consent(expired)]), stripe=stripe)
        with self.assertRaises(payments.NotApproved):
            start(body={"organization": ORG, "quote_id": "TEKLIF-ESKI"}, stripe=stripe)
        self.assertEqual(stripe.calls, [])

    def test_unknown_fields_and_live_provider_are_refused(self):
        with self.assertRaises(payments.InvalidRequest):
            start(body={"organization": ORG, "quote_id": QUOTE, "amount": "1"})

        class Live:
            mode = "live"

            def create_session(self, **_):
                raise AssertionError("must not be called")

        with self.assertRaises(TypeError):
            quote = signed_quote()
            payments.start_checkout(
                {"organization": ORG, "quote_id": QUOTE}, session=Session(OWNER), access=Access(),
                quotes=Quotes(quote), verifier=plan.HmacQuoteVerifier(KEY), consents=Consents([consent(quote)]),
                invoices=Invoices(), entitlements=Entitlements(), provider=Live(), clock=lambda: NOW)

    def test_open_paid_period_blocks_a_new_payment(self):
        stripe = Stripe()
        with self.assertRaises(payments.CheckoutUnavailable):
            start(entitlements=Entitlements(active=True), stripe=stripe)
        self.assertEqual(stripe.calls, [])

    def test_provider_failure_keeps_no_session_and_retry_uses_the_same_key(self):
        invoices = Invoices()
        with self.assertRaises(payments.CheckoutUnavailable):
            start(invoices=invoices, stripe=Stripe(fail=True))
        (row,) = invoices.rows.values()
        self.assertIsNone(row["checkout_session"])
        stripe = Stripe()
        self.assertEqual(start(invoices=invoices, stripe=stripe)["status"], "created")
        self.assertEqual(stripe.calls[0]["headers"]["Idempotency-key"], f"idpass-checkout-{row['name']}")

    def test_paid_invoice_opens_no_second_page(self):
        invoices, entitlements, row = paid_invoice()
        deliver(event(row), invoices, entitlements)
        stripe = Stripe()
        answer = start(invoices=invoices, entitlements=Entitlements(), stripe=stripe)
        self.assertEqual(answer["status"], "paid")
        self.assertNotIn("url", answer)
        self.assertEqual(stripe.calls, [])


class WebhookTest(unittest.TestCase):
    def test_signed_payment_is_one_charge_and_one_right(self):
        invoices, entitlements, row = paid_invoice()
        raw = event(row)
        first = deliver(raw, invoices, entitlements)
        second = deliver(raw, invoices, entitlements, at=NOW + timedelta(seconds=30))
        # Stripe may also send the asynchronous success for the same session.
        third = deliver(event(row, kind="checkout.session.async_payment_succeeded", event_id="evt_test_2"),
                        invoices, entitlements)

        self.assertEqual(first, {"status": "paid"})
        self.assertEqual(second, {"status": "duplicate"})
        self.assertEqual(third, {"status": "duplicate"})
        saved = invoices.rows[row["name"]]
        self.assertEqual((saved["status"], saved["payment_key"]), ("Paid", "cs_test_a1P350"))
        self.assertEqual(saved["paid_at"], NOW.isoformat())
        self.assertEqual(saved["period_end"], datetime(2027, 1, 25, 9, 0, tzinfo=UTC).isoformat())
        # Both reads of the invoice hold its lock, so two copies of the notice run one after the other.
        self.assertEqual(invoices.locked_reads, 3 * 2)
        self.assertEqual(sorted(r["addon"] for r in entitlements.rows.values()), ["branding", "connections"])
        self.assertEqual({r["addon"]: r["monthly"] for r in entitlements.rows.values()},
                         {"branding": 1900, "connections": 4900})

    def test_untrusted_notifications_change_nothing(self):
        invoices, entitlements, row = paid_invoice()
        raw = event(row)
        cases = {
            "bad-signature": stripe_header(raw, secret="whsec_" + "x" * 32),
            "stale": stripe_header(raw, at=NOW - timedelta(minutes=6)),
            "missing": "",
            "garbage": "t=abc,v1=zz",
        }
        for name, header in cases.items():
            with self.subTest(name):
                self.assertEqual(deliver(raw, invoices, entitlements, header=header),
                                 {"status": "rejected", "reason": "bad-signature"})
        self.assertEqual(deliver(event(row, livemode=True), invoices, entitlements),
                         {"status": "rejected", "reason": "live-event"})
        self.assertEqual(deliver(b"not json", invoices, entitlements),
                         {"status": "rejected", "reason": "bad-event"})
        self.assertEqual(invoices.rows[row["name"]]["status"], "Open")
        self.assertEqual(entitlements.rows, {})

    def test_mismatched_or_unpaid_events_keep_the_invoice_open(self):
        invoices, entitlements, row = paid_invoice()
        self.assertEqual(deliver(event(row, amount=100), invoices, entitlements),
                         {"status": "kept", "reason": "amount-mismatch"})
        self.assertEqual(deliver(event(row, session_id="cs_test_other"), invoices, entitlements),
                         {"status": "kept", "reason": "session-mismatch"})
        self.assertEqual(deliver(event({**row, "name": "unknown"}), invoices, entitlements),
                         {"status": "kept", "reason": "unknown-invoice"})
        self.assertEqual(deliver(event(row, paid="unpaid"), invoices, entitlements), {"status": "ignored"})
        self.assertEqual(deliver(event(row, kind="customer.created"), invoices, entitlements), {"status": "ignored"})
        self.assertEqual(invoices.rows[row["name"]]["status"], "Open")
        self.assertEqual(entitlements.rows, {})

    def test_failed_right_is_retried_without_a_second_charge(self):
        invoices, _, row = paid_invoice()

        class Broken(Entitlements):
            def ensure(self, invoice):
                raise OSError("database busy")

        raw = event(row)
        self.assertEqual(payments.handle_webhook(raw, stripe_header(raw), secret=HOOK_SECRET, invoices=invoices,
                                                 entitlements=Broken(), clock=lambda: NOW),
                         (503, {"status": "retry"}))
        # Frappe rolls the request back on a non-200 answer. Stripe sends the notification again.
        invoices.rows[row["name"]].update(status="Open", payment_key=None, paid_at=None, period_end=None)
        healed = Entitlements()
        self.assertEqual(payments.handle_webhook(raw, stripe_header(raw), secret=HOOK_SECRET, invoices=invoices,
                                                 entitlements=healed, clock=lambda: NOW),
                         (200, {"status": "paid"}))
        self.assertEqual(len(healed.rows), 2)
        self.assertEqual(invoices.rows[row["name"]]["status"], "Paid")

    def test_http_codes(self):
        invoices, entitlements, row = paid_invoice()
        raw = event(row)
        self.assertEqual(payments.handle_webhook(raw, "", secret=HOOK_SECRET, invoices=invoices,
                                                 entitlements=entitlements, clock=lambda: NOW)[0], 400)
        self.assertEqual(payments.handle_webhook(raw, stripe_header(raw), secret=HOOK_SECRET, invoices=invoices,
                                                 entitlements=entitlements, clock=lambda: NOW)[0], 200)


class Db:
    def __init__(self, rows):
        self.rows = rows

    def _find(self, kind, name):
        table = self.rows.setdefault(kind, {})
        if isinstance(name, dict):
            for key, row in table.items():
                if all(row.get(f) == v for f, v in name.items()):
                    return key, row
            return None, None
        return name, table.get(name)

    def get_value(self, kind, name, fields, as_dict=False, for_update=False):
        key, row = self._find(kind, name)
        if row is None:
            return None
        if fields == "name":
            return key
        if isinstance(fields, str):
            return row.get(fields)
        return {f: row.get(f) for f in fields}

    def get_values(self, kind, filters, fields, as_dict=False, for_update=False):
        return [{f: key if f == "name" else row.get(f) for f in fields} for key, row in self.rows.get(kind, {}).items()
                if all(row.get(f) == v for f, v in filters.items())]

    def set_value(self, kind, name, field, value=None):
        self.rows[kind][name].update(field if isinstance(field, dict) else {field: value})

    def exists(self, kind, name):
        return self._find(kind, name)[1] is not None


class Duplicate(Exception):
    pass


def site(user):
    db = Db({
        "Idpass Organization": {ORG: {"owner_user": OWNER}},
        "Idpass Organization Member": {"m1": {"organization": ORG, "user": OWNER, "role": "Admin"}},
    })

    def get_all(kind, filters, pluck=None, fields=None):
        rows = [(k, r) for k, r in sorted(db.rows.get(kind, {}).items())
                if all(r.get(f) == v for f, v in filters.items())]
        if pluck:
            return [k if pluck == "name" else r.get(pluck) for k, r in rows]
        return [SimpleNamespace(**{f: r.get(f) for f in fields}) for k, r in rows]

    def get_doc(values):
        values = dict(values)
        kind = values.pop("doctype")

        def insert(ignore_permissions=False):
            table = db.rows.setdefault(kind, {})
            # The unique entitlement_key index refuses a second row for the same invoice and add-on.
            key = values.get("entitlement_key")
            if doc.name in table or (key is not None and any(r.get("entitlement_key") == key for r in table.values())):
                raise Duplicate(key or doc.name)
            doc.name = doc.name or f"hash-{len(table) + 1}"
            table[doc.name] = values

        doc = SimpleNamespace(name=None, insert=insert)
        return doc

    return SimpleNamespace(session=SimpleNamespace(user=user), db=db, get_all=get_all, get_doc=get_doc,
                           has_permission=lambda *a, **kw: True, DuplicateEntryError=Duplicate,
                           PermissionError=PermissionError)


class CancelAfterPaymentTest(unittest.TestCase):
    def test_cancelled_add_on_leaves_the_next_invoice(self):
        f = site("Guest")
        invoice = {"name": payments.invoice_name(ORG, QUOTE), "organization": ORG, "branding_cents": 1900,
                   "connection_cents": 4900,
                   # The cancel page drops periods that ended on the real clock, so the period ends after it.
                   "period_end": (datetime.now(UTC) + timedelta(days=31)).replace(microsecond=0).isoformat()}
        store = payments.FrappeEntitlements(f)
        self.assertEqual(len(store.ensure(invoice)), 2)
        self.assertEqual(store.ensure(invoice), [])
        self.assertTrue(store.active_period(ORG, NOW))

        f.session.user = OWNER
        wiring = {"session": cancel.FrappeSessionUser(f), "owners": cancel.FrappeOwners(f)}
        before = cancel.cancel_page({}, subscriptions=cancel.FrappeSubscriptions(f, posting=False),
                                    clock=lambda: NOW, **wiring)
        self.assertEqual(before["next_total"], 1900 + 4900)

        done = cancel.cancel_addon({"addon": "branding"}, subscriptions=cancel.FrappeSubscriptions(f, posting=True),
                                   clock=lambda: NOW, **wiring)
        self.assertTrue(done["created"])
        after = cancel.cancel_page({}, subscriptions=cancel.FrappeSubscriptions(f, posting=False),
                                   clock=lambda: NOW, **wiring)
        lines = {item["name"]: item for item in after["addons"]}
        self.assertTrue(lines["branding"]["active"])
        self.assertEqual(lines["branding"]["next_charge"], 0)
        self.assertEqual(after["next_total"], 4900)


class PanelStateTest(unittest.TestCase):
    def state(self, user=OWNER, *, consent_row=None, invoice=None, quote=None):
        quote = quote or plan.monthly_quote({"organization": ORG}, session=Session(user), access=SimpleNamespace(
            member_organizations=lambda u: [ORG], can_view_billing=lambda u, o: True), store=Quotes(signed_quote()),
            verifier=plan.HmacQuoteVerifier(KEY), clock=lambda: NOW)
        return payments.payment_state(quote, user=user, is_owner=user == OWNER, consent=consent_row, invoice=invoice,
                                      now=NOW)

    def test_owner_sees_approve_then_pay_then_paid(self):
        self.assertEqual(self.state()["status"], "approve")
        self.assertEqual(self.state(consent_row=consent())["status"], "pay")
        invoices, entitlements, row = paid_invoice()
        deliver(event(row), invoices, entitlements)
        paid = self.state(consent_row=consent(), invoice=invoices.rows[row["name"]])
        self.assertEqual(paid["status"], "paid")
        self.assertEqual(paid["total"], "72.00")

    def test_member_sees_owner_only(self):
        self.assertEqual(self.state(MEMBER)["status"], "owner-only")


class ReviewFindingsTest(unittest.TestCase):
    """Cases from the independent review of ID-P350."""

    def test_second_quote_cannot_pay_a_period_that_is_paid(self):
        invoices, entitlements, row = paid_invoice()
        deliver(event(row), invoices, entitlements)
        later = signed_quote("TEKLIF-P350-2", branding=0, connections=0, usage=600)
        stripe = Stripe(session_id="cs_test_b2", url="https://checkout.stripe.com/c/pay/cs_test_b2")
        # A usage-only quote opens no add-on, so the paid invoice alone must block it.
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "Bu dönemin ödemesi alındı"):
            start(quote=later, consents=Consents([consent(later)]), invoices=invoices, stripe=stripe)
        self.assertEqual(stripe.calls, [])
        self.assertIn(ORG, invoices.locks)
        # After the paid month ends, the next quote can be paid.
        after = NOW + timedelta(days=32)
        next_quote = signed_quote("TEKLIF-P350-3", usage=600, branding=0, connections=0, expires=after + timedelta(days=1))
        next_quote["issued_at"] = (after - timedelta(hours=1)).isoformat()
        next_quote["signature"] = hmac.new(KEY, plan.canonical_quote(next_quote), hashlib.sha256).hexdigest()
        self.assertEqual(start(quote=next_quote, consents=Consents([consent(next_quote)]), invoices=invoices,
                               stripe=stripe, at=after)["status"], "created")

    def test_open_page_of_another_quote_blocks_a_second_page(self):
        invoices = Invoices()
        start(invoices=invoices)
        other = signed_quote("TEKLIF-P350-2")
        stripe = Stripe(session_id="cs_test_b2", url="https://checkout.stripe.com/c/pay/cs_test_b2")
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "Başka bir teklifin ödeme sayfası açık"):
            start(quote=other, consents=Consents([consent(other)]), invoices=invoices, stripe=stripe)
        self.assertEqual(stripe.calls, [])

    def test_payment_page_closes_with_the_quote(self):
        stripe = Stripe()
        start(stripe=stripe)
        form = dict(stripe.calls[0]["form"])
        # The quote expires one day after NOW. Stripe allows at most 24 hours.
        self.assertEqual(form["expires_at"], str(int((NOW + timedelta(days=1)).timestamp())))
        soon = signed_quote(expires=NOW + timedelta(minutes=20))
        stripe = Stripe()
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "süresi bitmek üzere"):
            start(quote=soon, consents=Consents([consent(soon)]), stripe=stripe)
        self.assertEqual(stripe.calls, [])

    def test_cancelled_add_on_is_not_charged_again(self):
        stripe = Stripe()
        with self.assertRaisesRegex(payments.CheckoutUnavailable, "iptal ettiğiniz"):
            start(entitlements=Entitlements(cancelled={"branding"}), stripe=stripe)
        self.assertEqual(stripe.calls, [])
        without = signed_quote(branding=0)
        self.assertEqual(start(quote=without, consents=Consents([consent(without)]),
                               entitlements=Entitlements(cancelled={"branding"}))["status"], "created")

    def test_overlapping_paid_invoice_gets_no_second_right_and_is_logged(self):
        invoices, entitlements, row = paid_invoice()
        deliver(event(row), invoices, entitlements)
        # A second invoice that was opened before the guard, for example by an older release.
        second = dict(row, name="second-invoice", quote_id="TEKLIF-P350-2", checkout_session="cs_test_b2",
                      status="Open", payment_key=None, paid_at=None, period_end=None)
        invoices.rows[second["name"]] = second
        logged = []
        answer = deliver(event(second, event_id="evt_test_9"), invoices, Entitlements(),
                         at=NOW + timedelta(hours=1), log=lambda reason, details: logged.append((reason, details)))
        self.assertEqual(answer, {"status": "paid", "reason": "period-overlap"})
        self.assertEqual(invoices.rows["second-invoice"]["status"], "Paid")
        self.assertEqual(logged[0][0], "period-overlap")
        self.assertEqual(logged[0][1]["session"], "cs_test_b2")

    def test_unmatched_payments_are_logged(self):
        invoices, entitlements, row = paid_invoice()
        logged = []
        deliver(event(row, amount=100), invoices, entitlements, log=lambda reason, details: logged.append(reason))
        deliver(event({**row, "name": "unknown"}), invoices, entitlements, log=lambda reason, details: logged.append(reason))
        self.assertEqual(logged, ["amount-mismatch", "unknown-invoice"])

    def test_other_test_events_without_an_object_are_ignored(self):
        invoices, entitlements, _ = paid_invoice()
        raw = json.dumps({"id": "evt_test_x", "type": "customer.created", "livemode": False, "data": {}}).encode()
        self.assertEqual(deliver(raw, invoices, entitlements), {"status": "ignored"})

    def test_odd_digits_in_the_signature_header_are_refused(self):
        raw = b"{}"
        self.assertFalse(payments.verify_stripe_signature(raw, "t=\u00b2,v1=" + "0" * 64, HOOK_SECRET, 0))

    def test_expired_payment_page_is_shown_as_expired(self):
        invoices = Invoices()
        start(invoices=invoices)
        (row,) = invoices.rows.values()
        quote = plan.monthly_quote({"organization": ORG}, session=Session(OWNER), access=SimpleNamespace(
            member_organizations=lambda u: [ORG], can_view_billing=lambda u, o: True), store=Quotes(signed_quote()),
            verifier=plan.HmacQuoteVerifier(KEY), clock=lambda: NOW)
        state = payments.payment_state(quote, user=OWNER, is_owner=True, consent=consent(), invoice=row,
                                       now=NOW + timedelta(hours=25))
        self.assertEqual(state["status"], "expired")


QUOTE_DIR = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud/www/idpass-quote"
QUOTE_SPEC = importlib.util.spec_from_file_location("idpass_quote_page_p350", QUOTE_DIR / "index.py")
quote_page = importlib.util.module_from_spec(QUOTE_SPEC)
QUOTE_SPEC.loader.exec_module(quote_page)


def render_quote(quote, payment):
    import jinja2

    env = jinja2.Environment(
        loader=jinja2.ChoiceLoader([
            jinja2.FileSystemLoader(str(QUOTE_DIR)),
            jinja2.DictLoader({"templates/web.html": "{% block page_content %}{% endblock %}"}),
        ]),
        autoescape=True,
    )
    env.globals["_"] = lambda text: text
    return env.get_template("index.html").render(quote=quote, payment=payment)


class QuotePagePaymentTest(unittest.TestCase):
    """The quote page offers approval, then payment, then shows the paid invoice."""

    def panel_site(self, user=OWNER):
        f = site(user)
        f.sessions = SimpleNamespace(get_csrf_token=lambda: "csrf-p350")
        f.form_dict = {}
        return f

    def shown(self, user=OWNER):
        return plan.monthly_quote({"organization": ORG}, session=Session(user), access=SimpleNamespace(
            member_organizations=lambda u: [ORG], can_view_billing=lambda u, o: True), store=Quotes(signed_quote()),
            verifier=plan.HmacQuoteVerifier(KEY), clock=lambda: NOW)

    def test_owner_path_on_the_page(self):
        f = self.panel_site()
        quote = self.shown()

        approve = quote_page.payment_panel(f, quote)
        self.assertEqual((approve["status"], approve["csrf"]), ("approve", "csrf-p350"))
        html = render_quote(quote, approve)
        self.assertIn('action="/api/method/idpass_cloud.overage_consent.accept"', html)
        self.assertIn('name="total" value="72.00"', html)
        self.assertNotIn("idpass_cloud.payments.start", html)

        row = consent()
        f.db.rows.setdefault("Idpass Overage Consent", {})[payments.invoice_name(ORG, QUOTE)] = row
        pay = quote_page.payment_panel(f, quote)
        self.assertEqual(pay["status"], "pay")
        html = render_quote(quote, pay)
        self.assertIn('action="/api/method/idpass_cloud.payments.start"', html)
        self.assertIn('name="quote_id" value="TEKLIF-P350-1"', html)
        self.assertNotIn("idpass_cloud.overage_consent.accept", html)

        invoices, entitlements, invoice = paid_invoice()
        deliver(event(invoice), invoices, entitlements)
        f.db.rows.setdefault("Idpass Invoice", {})[invoice["name"]] = invoices.rows[invoice["name"]]
        paid = quote_page.payment_panel(f, quote, notice="done")
        self.assertEqual(paid["status"], "paid")
        html = render_quote(quote, paid)
        self.assertIn("Ödeme alındı.", html)
        self.assertIn("72.00 USD", html)
        self.assertIn("25 Ocak 2027 Pazartesi", html)
        self.assertNotIn("<form", html)

    def test_member_gets_no_button(self):
        f = self.panel_site(MEMBER)
        state = quote_page.payment_panel(f, self.shown(MEMBER))
        self.assertEqual(state["status"], "owner-only")
        self.assertNotIn("<form", render_quote(self.shown(MEMBER), state))

    def test_cancelled_return_says_no_payment_was_taken(self):
        f = self.panel_site()
        f.db.rows.setdefault("Idpass Overage Consent", {})[payments.invoice_name(ORG, QUOTE)] = consent()
        state = quote_page.payment_panel(f, self.shown(), notice="cancelled")
        self.assertIn("Ödeme yapılmadı.", render_quote(self.shown(), state))
        self.assertIsNone(quote_page.payment_panel(f, self.shown(), notice="<script>")["notice"])


if __name__ == "__main__":
    unittest.main()
