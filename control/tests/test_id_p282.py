"""ID-P282 (IP-U02): the customer page /idpass-quote shows the server quote at the same price.

The server quote comes from cloud/quote.mjs, the code the pricing service runs. The page reads the
signed record through plan.monthly_quote() and renders it with the real template. Test key and
test data only. No Frappe site, no real customer, no payment.
"""

import hashlib
import hmac
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import types
import unittest
from datetime import UTC, datetime

import jinja2

REPO = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

PAGE_DIR = REPO / "control/idpass_cloud/www/idpass-quote"
SPEC = importlib.util.spec_from_file_location("idpass_quote_page", PAGE_DIR / "index.py")
page = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(page)
# Use the plan module the page loaded. Another test may have imported it under a second name.
HmacQuoteVerifier = page._plan.HmacQuoteVerifier
QuoteUnavailable = page._plan.QuoteUnavailable
canonical_quote = page._plan.canonical_quote

KEY = b"k" * 32  # Test key only.
ORG = "ORG-DENEME"
USER = "yonetici@deneme.example"
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=UTC)
DRAFT = {"retainedUsers": 11000, "branding": True, "connections": 1}

SERVER = """
const {quoteMonthly} = await import(process.argv[1])
try { process.stdout.write(JSON.stringify(quoteMonthly(JSON.parse(process.argv[2])))) }
catch (error) { process.stdout.write(JSON.stringify({refused: error.name})) }
"""


def server_quote(draft):
    node = shutil.which("node")
    if node is None:
        raise AssertionError("node is required to run the server quote")
    out = subprocess.run(
        [node, "--input-type=module", "-e", SERVER, (REPO / "cloud/quote.mjs").as_uri(), json.dumps(draft)],
        check=True, capture_output=True, text=True,
    ).stdout
    return json.loads(out)


def record_for(quote, unsigned=None):
    record = {
        "quote_id": "Q-P282", "organization": ORG, "currency": "USD",
        "usage_cents": quote["usageCents"], "branding_cents": quote["brandingCents"],
        "connection_cents": quote["connectionCents"], "total_cents": quote["totalCents"],
        "issued_at": "2026-12-23T09:00:00+00:00", "expires_at": "2026-12-23T11:00:00+00:00",
    }
    record["signature"] = hmac.new(KEY, canonical_quote(record), hashlib.sha256).hexdigest()
    record.update(unsigned or {})
    return record


class Session:
    def current_user(self):
        return USER


class Access:
    def member_organizations(self, user):
        return [ORG] if user == USER else []

    def can_view_billing(self, user, organization):
        return (user, organization) == (USER, ORG)


class Store:
    def __init__(self, record):
        self.record = record

    def latest_quote(self, organization):
        return dict(self.record)


def shown(record):
    return page.quote_page({}, session=Session(), access=Access(), store=Store(record),
                           verifier=HmacQuoteVerifier(KEY), clock=lambda: NOW)


def render(quote):
    env = jinja2.Environment(
        loader=jinja2.ChoiceLoader([
            jinja2.FileSystemLoader(str(PAGE_DIR)),
            jinja2.DictLoader({"templates/web.html": "{% block page_content %}{% endblock %}"}),
        ]),
        autoescape=True,
    )
    env.globals["_"] = lambda text: text
    return env.get_template("index.html").render(quote=quote)


class QuotePageTest(unittest.TestCase):
    def test_a_page_shows_the_server_quote_of_70_dollars(self):
        server = server_quote(DRAFT)
        self.assertEqual(server, {"usageCents": 200, "brandingCents": 1900, "connectionCents": 4900,
                                  "totalCents": 7000})

        quote = shown(record_for(server))
        self.assertEqual(quote["status"], "valid")
        self.assertEqual(quote["total"], "70.00")
        self.assertEqual([(line["kind"], line["amount"]) for line in quote["lines"]],
                         [("usage", "2.00"), ("branding", "19.00"), ("connections", "49.00")])

        html = render(quote)
        self.assertIn("70.00 USD", html)
        for amount in ("2.00 USD", "19.00 USD", "49.00 USD"):
            self.assertIn(amount, html)
        self.assertIn("23 Aralık 2026 Çarşamba", html)
        self.assertIn("vergi dahil değildir", html)

    def test_b_unapproved_extra_item_never_enters_the_page(self):
        # The server refuses an item that is not in the approved price list.
        self.assertEqual(server_quote({**DRAFT, "supportCents": 500}), {"refused": "TypeError"})

        server = server_quote(DRAFT)
        # A total that counts an unsigned extra line is refused. The page shows no amount.
        with self.assertRaisesRegex(QuoteUnavailable, "doğrulanamadı"):
            shown(record_for({**server, "totalCents": 7500}, {"support_cents": 500}))
        # An unsigned extra line beside the signed total is not shown.
        quote = shown(record_for(server, {"support_cents": 500}))
        html = render(quote)
        self.assertIn("70.00 USD", html)
        self.assertNotIn("5.00", html)
        self.assertNotIn("support", html)
        self.assertNotIn("75.00", html)

    def test_expired_quote_shows_no_amount(self):
        quote = page.quote_page({}, session=Session(), access=Access(), store=Store(record_for(server_quote(DRAFT))),
                                verifier=HmacQuoteVerifier(KEY),
                                clock=lambda: datetime(2026, 12, 23, 11, 0, tzinfo=UTC))
        html = render(quote)
        self.assertEqual(quote["status"], "expired")
        self.assertNotIn("USD", html)
        self.assertIn("Güncel teklif isteyin.", html)

    def test_page_copies_no_price(self):
        for name in ("index.py", "index.html"):
            source = (PAGE_DIR / name).read_text(encoding="utf-8")
            for price in ("1900", "4900", "19.00", "49.00", "10000", "70.00"):
                self.assertNotIn(price, source, f"{name} copies the price {price}")

    def test_get_context_reads_the_session_organization_and_maps_errors(self):
        thrown = []

        class Throw(Exception):
            pass

        def throw(message, kind):
            thrown.append((message, kind))
            raise Throw(message)

        fake = types.SimpleNamespace(
            session=types.SimpleNamespace(user="Guest"), form_dict={}, throw=throw,
            PermissionError="PermissionError", ValidationError="ValidationError",
            conf={"idpass_quote_signing_key": KEY.decode()},
        )
        original = page._frappe
        page._frappe = fake
        try:
            with self.assertRaises(Throw):
                page.get_context(types.SimpleNamespace())
        finally:
            page._frappe = original
        self.assertEqual(thrown, [("Oturum açmanız gerekiyor", "PermissionError")])


if __name__ == "__main__":
    unittest.main()
