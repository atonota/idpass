// ID-P350 (IP-F04) bridge: the panel's Python StripeTestCheckout sends Stripe the same request as
// StripeTestCheckout in cloud/checkout.mjs. Both refuse a live key. No network: both talk to a stand-in.
// Test key only. No real customer and no money.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {StripeTestCheckout} from '../cloud/checkout.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PYTHON = process.env.IDPASS_PYTHON || 'python3'
const KEY = 'sk_test_' + 'P350'.repeat(6)
const INPUT = {orderId: 'inv-p350', plan: 'monthly', amount: 7200, currency: 'USD', idempotencyKey: 'idpass-checkout-inv-p350', expiresAt: 1798003600}
const RETURNS = {successUrl: 'https://site.idpass.test/idpass-quote?payment=done', cancelUrl: 'https://site.idpass.test/idpass-quote?payment=cancelled'}
const ANSWER = {id: 'cs_test_bridge1', url: 'https://checkout.stripe.com/c/pay/cs_test_bridge1', livemode: false, expires_at: 1798000000}

// The Python adapter with a stand-in opener. Prints the request it sent, or the refusal of a live key.
const PRODUCER = String.raw`
import io, json, sys, urllib.parse
sys.path.insert(0, sys.argv[1])
from control.idpass_cloud.payments import StripeTestCheckout
key, returns, data, answer = sys.argv[2], json.loads(sys.argv[3]), json.loads(sys.argv[4]), sys.argv[5]
seen = {}
class Reply(io.BytesIO):
    status = 200
def opener(request, timeout):
    seen.update(url=request.full_url, method=request.get_method(),
                authorization=request.get_header("Authorization"), idempotency=request.get_header("Idempotency-key"),
                form=urllib.parse.parse_qsl(request.data.decode(), keep_blank_values=True))
    return Reply(answer.encode())
try:
    StripeTestCheckout(secret_key="sk_live_" + "P350" * 6, success_url=returns["successUrl"], cancel_url=returns["cancelUrl"], opener=opener)
    live = "accepted"
except TypeError:
    live = "refused"
adapter = StripeTestCheckout(secret_key=key, success_url=returns["successUrl"], cancel_url=returns["cancelUrl"], opener=opener)
session = adapter.create_session(order_id=data["orderId"], plan=data["plan"], amount=data["amount"],
                                 currency=data["currency"], idempotency_key=data["idempotencyKey"],
                                 expires_at=data["expiresAt"])
print(json.dumps({"live": live, "request": seen, "session": {"id": session["id"], "url": session["url"]}}))
`

function python() {
  return JSON.parse(execFileSync(PYTHON, ['-I', '-c', PRODUCER, ROOT, KEY, JSON.stringify(RETURNS), JSON.stringify(INPUT), JSON.stringify(ANSWER)], {encoding: 'utf8'}))
}

async function node() {
  let seen
  const fetch = async (url, options) => {
    seen = {url, method: options.method, authorization: options.headers.Authorization,
      idempotency: options.headers['Idempotency-Key'], form: [...new URLSearchParams(options.body)]}
    return {status: 200, json: async () => ANSWER}
  }
  let live = 'accepted'
  try {
    new StripeTestCheckout({secretKey: 'sk_live_' + 'P350'.repeat(6), ...RETURNS, fetch})
  } catch (error) {
    if (error instanceof TypeError) live = 'refused'
  }
  const session = await new StripeTestCheckout({secretKey: KEY, ...RETURNS, fetch}).createSession(INPUT)
  return {live, request: seen, session: {id: session.id, url: session.url}}
}

test('ID-P350 bridge A: Python and Node send Stripe the same Checkout request', async () => {
  const fromPython = python()
  const fromNode = await node()
  assert.deepEqual(fromPython.request, fromNode.request)
  assert.equal(fromNode.request.url, 'https://api.stripe.com/v1/checkout/sessions')
  assert.equal(fromNode.request.idempotency, INPUT.idempotencyKey)
  assert.deepEqual(Object.fromEntries(fromNode.request.form)['line_items[0][price_data][unit_amount]'], '7200')
  // The payment page closes with the quote.
  assert.equal(Object.fromEntries(fromNode.request.form).expires_at, '1798003600')
  // Both keep the approved currency. Stripe's adaptive pricing would show another currency.
  assert.equal(Object.fromEntries(fromNode.request.form)['adaptive_pricing[enabled]'], 'false')
  assert.deepEqual(fromPython.session, fromNode.session)
})

test('ID-P350 bridge B: both adapters refuse a live key', async () => {
  assert.equal(python().live, 'refused')
  assert.equal((await node()).live, 'refused')
})
