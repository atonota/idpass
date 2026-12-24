// ID-P282 (IP-U02): the server quote and the management panel show the same draft price.
// Draft: 11000 retained accounts, one connection and branding is 70 USD before tax.
// An item that is not in the approved price list never enters the quote.
// The panel runs as real Python code (control/idpass_cloud/plan.py) with a test key and test data.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {quoteMonthly} from '@atonota/idpass/cloud/quote'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PYTHON = process.env.IDPASS_PYTHON || 'python3'
const DRAFT = Object.freeze({retainedUsers: 11000, branding: true, connections: 1})

// Signs a test record with a test key and asks the panel for the quote. No Frappe, no real data.
const PANEL = String.raw`
import hashlib, hmac, json, sys
from datetime import UTC, datetime
sys.path.insert(0, sys.argv[1])
from control.idpass_cloud.plan import HmacQuoteVerifier, QuoteUnavailable, canonical_quote, monthly_quote

KEY = b"k" * 32
ORG = "ORG-DENEME"
USER = "yonetici@deneme.example"
record = {"quote_id": "Q-P282", "organization": ORG, "currency": "USD",
          "issued_at": "2026-12-23T09:00:00+00:00", "expires_at": "2026-12-23T11:00:00+00:00"}
extra = json.loads(sys.stdin.read())
record.update(extra.pop("signed"))
record["signature"] = hmac.new(KEY, canonical_quote(record), hashlib.sha256).hexdigest()
record.update(extra)

class Session:
    def current_user(self): return USER
class Access:
    def member_organizations(self, user): return [ORG]
    def can_view_billing(self, user, organization): return True
class Store:
    def latest_quote(self, organization): return dict(record)

try:
    print(json.dumps(monthly_quote({}, session=Session(), access=Access(), store=Store(),
                                   verifier=HmacQuoteVerifier(KEY),
                                   clock=lambda: datetime(2026, 12, 23, 10, 0, tzinfo=UTC))))
except QuoteUnavailable as error:
    print(json.dumps({"refused": str(error)}))
`

function panel(quote, unsigned = {}) {
  const signed = {
    usage_cents: quote.usageCents,
    branding_cents: quote.brandingCents,
    connection_cents: quote.connectionCents,
    total_cents: quote.totalCents,
  }
  const out = execFileSync(PYTHON, ['-I', '-c', PANEL, ROOT], {input: JSON.stringify({signed, ...unsigned})})
  return JSON.parse(out)
}

test('ID-P282 A: server and panel both show 70 USD for 11000 accounts, one connection and branding', () => {
  const server = quoteMonthly(DRAFT)
  assert.deepEqual(server, {usageCents: 200, brandingCents: 1900, connectionCents: 4900, totalCents: 7000})

  const shown = panel(server)
  assert.equal(shown.status, 'valid')
  assert.equal(shown.currency, 'USD')
  assert.equal(shown.total, '70.00')
  assert.deepEqual(shown.lines, [
    {kind: 'usage', amount: '2.00'},
    {kind: 'branding', amount: '19.00'},
    {kind: 'connections', amount: '49.00'},
  ])
})

test('ID-P282 B: an unapproved extra item never enters the quote', () => {
  // The server refuses an item that is not in the approved price list.
  for (const extra of [{support: true}, {supportCents: 500}, {extraLines: [{cents: 500}]}]) {
    assert.throws(() => quoteMonthly({...DRAFT, ...extra}), TypeError, `accepted ${JSON.stringify(extra)}`)
  }

  // The panel refuses a record whose total includes an unsigned extra line.
  const server = quoteMonthly(DRAFT)
  assert.match(panel({...server, totalCents: 7500}, {support_cents: 500}).refused, /doğrulanamadı/)
  // An unsigned extra line beside a correct total is not shown.
  const shown = panel(server, {support_cents: 500})
  assert.equal(shown.total, '70.00')
  assert.deepEqual(shown.lines.map(line => line.kind), ['usage', 'branding', 'connections'])
  assert.doesNotMatch(JSON.stringify(shown), /support|5\.00/)
})
