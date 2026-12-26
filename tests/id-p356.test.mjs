// ID-P356: international sales go through Paddle instead of Stripe.
// Paddle is the merchant of record and pays the sales tax. Stripe code stays and remains the default.
// Paddle's sandbox answers come from tests/fixtures/paddle-sandbox. No request reaches a real Paddle address.
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {createHmac} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {CheckoutSessions, PaddleLiveCheckout, PaddleSandboxCheckout, signOffer} from '../cloud/checkout.mjs'
import {paddleEventVerifier, paymentHookHandler, PaymentResults} from '../cloud/payment-hook.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PYTHON = process.env.IDPASS_PYTHON || 'python3'
const fixture = name => JSON.parse(readFileSync(new URL(`fixtures/paddle-sandbox/${name}`, import.meta.url), 'utf8'))
const API_KEY = 'pdl_sdbx_apikey_' + 'p356'.repeat(8)
const LIVE_KEY = 'pdl_live_apikey_' + 'p356'.repeat(8)
const HOOK_SECRET = 'pdl_ntfset_' + 'p356'.repeat(8)
const PAGE = 'https://site.idpass.test/idpass-pay'
const TXN = 'txn_01jfp356sandbox00000000001'
const INPUT = {orderId: 'inv-p356', plan: 'monthly', amount: 7200, currency: 'USD', idempotencyKey: 'idpass-checkout-inv-p356', expiresAt: 1798003600}
const NOW = Date.parse('2026-12-25T09:05:00Z')

// The sandbox answer echoes the custom data the request sent, like Paddle does.
function sandboxAnswer(body) {
  const answer = fixture('transaction-created.json')
  answer.data.custom_data = body.custom_data
  return answer
}

// The panel's Python adapter with a stand-in opener. Prints the request it sent and the refusal of a live key.
const PRODUCER = String.raw`
import io, json, sys
sys.path.insert(0, sys.argv[1])
from control.idpass_cloud.payments import PaddleTestCheckout
key, page, data, answer = sys.argv[2], sys.argv[3], json.loads(sys.argv[4]), json.loads(sys.argv[5])
seen = {}
class Reply(io.BytesIO):
    status = 201
def opener(request, timeout):
    body = json.loads(request.data)
    seen.update(url=request.full_url, method=request.get_method(), authorization=request.get_header("Authorization"),
                body=body)
    answer["data"]["custom_data"] = body["custom_data"]
    return Reply(json.dumps(answer).encode())
try:
    PaddleTestCheckout(api_key="pdl_live_apikey_" + "p356" * 8, checkout_url=page, opener=opener)
    live = "accepted"
except TypeError:
    live = "refused"
session = PaddleTestCheckout(api_key=key, checkout_url=page, opener=opener).create_session(
    order_id=data["orderId"], plan=data["plan"], amount=data["amount"], currency=data["currency"],
    idempotency_key=data["idempotencyKey"], expires_at=data["expiresAt"])
print(json.dumps({"live": live, "request": seen, "session": {"id": session["id"], "url": session["url"]}}))
`

function python() {
  return JSON.parse(execFileSync(PYTHON, ['-I', '-c', PRODUCER, ROOT, API_KEY, PAGE, JSON.stringify(INPUT), JSON.stringify(fixture('transaction-created.json'))], {encoding: 'utf8'}))
}

function recordingFetch() {
  const calls = []
  const fetch = async (url, options) => {
    const body = JSON.parse(options.body)
    calls.push({url, method: options.method, authorization: options.headers.Authorization, body})
    return {status: 201, json: async () => sandboxAnswer(body)}
  }
  return {fetch, calls}
}

function sign(raw, {secret = HOOK_SECRET, at = NOW} = {}) {
  const stamp = Math.floor(at / 1000)
  return `ts=${stamp};h1=${createHmac('sha256', secret).update(`${stamp}:`).update(raw).digest('hex')}`
}

function paidNotice() {
  const event = fixture('transaction-completed.json')
  event.data.custom_data.idpass_invoice = 'inv-p356'
  return Buffer.from(JSON.stringify(event))
}

function invoiceStore() {
  const rows = new Map([['ACC-1/INV-1', {account: 'ACC-1', invoice: 'INV-1', amount: 7200, currency: 'USD', status: 'open'}]])
  return {
    rows,
    read: async ({account, invoice}) => (rows.has(`${account}/${invoice}`) ? {...rows.get(`${account}/${invoice}`)} : null),
    markPaid: async ({account, invoice, amount, currency, paymentKey}) => {
      const row = rows.get(`${account}/${invoice}`)
      if (row?.status !== 'open' || row.amount !== amount || row.currency !== currency) return false
      Object.assign(row, {status: 'paid', paymentKey})
      return true
    },
  }
}

const orders = {read: async orderId => (orderId === 'inv-p356' ? {orderId, account: 'ACC-1', invoice: 'INV-1', sessionId: TXN} : null)}

test('ID-P356-A: the panel and the Node library send Paddle the same sandbox transaction', async () => {
  const fromPython = python()
  const {fetch, calls} = recordingFetch()
  let live = 'accepted'
  try {
    new PaddleSandboxCheckout({apiKey: LIVE_KEY, checkoutUrl: PAGE, fetch})
  } catch (error) {
    if (error instanceof TypeError) live = 'refused'
  }
  const session = await new PaddleSandboxCheckout({apiKey: API_KEY, checkoutUrl: PAGE, fetch}).createSession(INPUT)
  assert.deepEqual(fromPython.request, calls[0])
  assert.equal(calls[0].url, 'https://sandbox-api.paddle.com/transactions')
  assert.equal(calls[0].body.items[0].price.unit_price.amount, '7200')
  // The offer excludes tax. Paddle adds the buyer's tax and pays it as merchant of record.
  assert.equal(calls[0].body.items[0].price.tax_mode, 'external')
  assert.deepEqual(session, {id: TXN, url: `${PAGE}?_ptxn=${TXN}`})
  assert.deepEqual(fromPython.session, session)
  assert.deepEqual([fromPython.live, live], ['refused', 'refused'])
})

test('ID-P356-A: a signed offer opens one Paddle page, and a live Paddle account needs approval', async () => {
  const secret = new Uint8Array(32).fill(7)
  const offer = signOffer({secret, payload: {orderId: 'inv-p356', customer: 'ACC-1', plan: 'monthly', amount: 7200, currency: 'USD', expiresAt: NOW + 86_400_000}})
  const {fetch, calls} = recordingFetch()
  const claimed = {claim: async () => ({claimed: true, leaseId: 'lease-1'}), save: async () => true, release: async () => {}}
  const sessions = new CheckoutSessions({secret, provider: new PaddleSandboxCheckout({apiKey: API_KEY, checkoutUrl: PAGE, fetch}), store: claimed, now: () => NOW})
  assert.deepEqual(await sessions.open({customer: 'ACC-1', offer}), {status: 'created', orderId: 'inv-p356', sessionId: TXN, url: `${PAGE}?_ptxn=${TXN}`})
  assert.equal(calls.length, 1)
  const live = new PaddleLiveCheckout({apiKey: LIVE_KEY, checkoutUrl: PAGE, fetch})
  assert.throws(() => new CheckoutSessions({secret, provider: live, store: claimed}), /Yalnız test ödeme sağlayıcısı/)
  assert.ok(new CheckoutSessions({secret, provider: live, store: claimed, liveApproved: true}))
})

test('ID-P356-C: a Paddle notification with a bad signature is refused and a good one pays once', async () => {
  const invoices = invoiceStore()
  const results = new PaymentResults({verifyEvent: paddleEventVerifier({webhookSecret: HOOK_SECRET, orders, now: () => NOW}), invoices})
  const raw = paidNotice()
  for (const signature of [sign(raw, {secret: 'pdl_ntfset_' + 'x'.repeat(32)}), sign(raw, {at: NOW - 600_000}), sign(Buffer.from('{}')), 'ts=1;h1=zz']) {
    assert.deepEqual(await results.apply({rawBody: raw, signature}), {status: 'rejected', reason: 'bad-signature'})
  }
  assert.equal(invoices.rows.get('ACC-1/INV-1').status, 'open')
  // Another transaction of the same order is not the payment of this order.
  const other = JSON.parse(raw)
  other.data.id = 'txn_01jfp356sandbox00000000009'
  const otherRaw = Buffer.from(JSON.stringify(other))
  assert.deepEqual(await results.apply({rawBody: otherRaw, signature: sign(otherRaw)}), {status: 'rejected', reason: 'bad-event'})
  assert.deepEqual(await results.apply({rawBody: raw, signature: sign(raw)}), {status: 'paid'})
  assert.deepEqual(await results.apply({rawBody: raw, signature: sign(raw)}), {status: 'duplicate'})
  const handler = paymentHookHandler(results, {signatureHeader: 'paddle-signature'})
  const response = await handler(new Request('https://site.idpass.test/hook', {method: 'POST', body: raw, headers: {'paddle-signature': 'ts=1;h1=' + '0'.repeat(64)}}))
  assert.equal(response.status, 400)
})

test('ID-P356-B: the panel acceptance A, B and C pass with Paddle, including a full refund', () => {
  // The panel keeps refunds and add-on rights. Its own tests run here from the repository root.
  // Only the standard library is needed. The page rendering tests run in the python job with jinja2.
  const run = spawnSync(PYTHON, ['-m', 'unittest', '-v', 'control.tests.test_id_p356.AcceptanceTest',
    'control.tests.test_id_p356.PaidPathFlowTest'], {cwd: ROOT, encoding: 'utf8'})
  assert.equal(run.status, 0, run.stderr)
  for (const name of ['test_a_customer_approves_and_pays_with_paddle_and_the_add_ons_open',
    'test_b_full_refund_opens_a_refund_row_and_closes_the_add_ons', 'test_c_notification_with_a_bad_signature_is_refused',
    'test_twenty_steps']) {
    assert.match(run.stderr, new RegExp(`${name} \\([^)]+\\)(\\n[^\\n]*)? \\.\\.\\. ok\\n`))
  }
})
