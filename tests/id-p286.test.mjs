import assert from 'node:assert/strict'
import {createHmac} from 'node:crypto'
import {createRequire} from 'node:module'
import test from 'node:test'
import {PaymentResults, paymentHookHandler, stripeEventVerifier} from '../cloud/payment-hook.mjs'

// Only isolated trial data is used. No Stripe account is reached and no money moves.
// The official stripe package is not a dependency, and CI installs nothing.
// Set IDPASS_STRIPE_MODULE to an installed stripe package directory to run these tests with the real library.
// Otherwise a stand-in with Stripe's documented signature scheme is used. That run does not prove the real library.
const SECRET = 'whsec_trial_p286_only'
const HEADER = 'stripe-signature'
const HOOK = 'https://idpass.example/cloud/payment-hook'

function stripeLibrary() {
  const dir = process.env.IDPASS_STRIPE_MODULE
  if (dir) {
    const Stripe = createRequire(`${dir.replace(/\/$/, '')}/`)('stripe')
    return {real: true, stripe: new Stripe('sk_test_p286_trial')}
  }
  const constructEventAsync = async (payload, header, secret) => {
    assert.ok(Buffer.isBuffer(payload), 'the raw body must reach the library untouched')
    const parts = Object.fromEntries(String(header).split(',').map(part => part.split('=')))
    const expected = createHmac('sha256', secret).update(`${parts.t}.${payload.toString('utf8')}`).digest('hex')
    if (parts.v1 !== expected) throw new Error('No signatures found matching the expected signature for payload')
    return JSON.parse(payload.toString('utf8'))
  }
  return {real: false, stripe: {webhooks: {constructEventAsync}}}
}

const library = stripeLibrary()
const label = library.real ? 'gerçek stripe kitaplığı' : 'stripe benzetimi'

// Stripe's v1 signature: HMAC-SHA256 of "timestamp.body" with the endpoint secret.
function signed(event, secret = SECRET) {
  const body = JSON.stringify(event)
  const t = Math.floor(Date.now() / 1000)
  const v1 = createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')
  return {body, signature: `t=${t},v1=${v1}`}
}

const completed = (orderId, amount, currency = 'try', extra = {}) => ({
  id: `evt_${orderId}`, object: 'event', type: 'checkout.session.completed', livemode: false,
  data: {object: {id: `cs_test_${orderId}`, object: 'checkout.session', client_reference_id: orderId,
    amount_total: amount, currency, payment_status: 'paid', livemode: false, ...extra}},
})

function trial() {
  const orders = new Map([['ord-p286-1', {orderId: 'ord-p286-1', account: 'hesap-p286', invoice: 'FTR-P286-1'}]])
  const rows = new Map([['FTR-P286-1', {account: 'hesap-p286', invoice: 'FTR-P286-1', amount: 49_900, currency: 'TRY', status: 'open'}]])
  let writes = 0
  const invoices = {
    read: async ({account, invoice}) => {
      const row = rows.get(invoice)
      return row && row.account === account ? {...row} : null
    },
    markPaid: async ({invoice, amount, currency, paymentKey}) => {
      const row = rows.get(invoice)
      if (!row || row.status !== 'open' || row.amount !== amount || row.currency !== currency) return false
      writes++
      Object.assign(row, {status: 'paid', paymentKey})
      return true
    },
  }
  const verifyEvent = stripeEventVerifier({
    stripe: library.stripe, endpointSecret: SECRET, orders: {read: async orderId => orders.get(orderId) ?? null},
  })
  const handler = paymentHookHandler(new PaymentResults({verifyEvent, invoices}), {signatureHeader: HEADER})
  const send = ({body, signature}) => handler(new Request(HOOK, {method: 'POST', body, headers: {[HEADER]: signature}}))
  return {send, invoice: () => rows.get('FTR-P286-1'), writes: () => writes}
}

test(`ID-P286-A geçerli Stripe bildirimi siparişin faturasına bir kez yazılır (${label})`, async () => {
  const area = trial()
  const notice = signed(completed('ord-p286-1', 49_900))

  const first = await area.send(notice)
  assert.equal(first.status, 200)
  assert.deepEqual(await first.json(), {status: 'paid'})
  const again = await area.send(notice)
  assert.deepEqual(await again.json(), {status: 'duplicate'})

  assert.equal(area.invoice().status, 'paid')
  assert.equal(area.writes(), 1)
})

test(`ID-P286-B geçersiz veya farklı tutarlı Stripe bildirimi hak açmaz (${label})`, async () => {
  const area = trial()
  const good = signed(completed('ord-p286-1', 49_900))

  const forged = await area.send(signed(completed('ord-p286-1', 49_900), 'whsec_baska_hesap'))
  assert.equal(forged.status, 400)
  assert.deepEqual(await forged.json(), {status: 'rejected', reason: 'bad-signature'})

  const changed = await area.send({body: good.body.replace('49900', '100'), signature: good.signature})
  assert.equal(changed.status, 400)

  const cheaper = await area.send(signed(completed('ord-p286-1', 100)))
  assert.deepEqual(await cheaper.json(), {status: 'kept', reason: 'amount-mismatch'})

  const otherCurrency = await area.send(signed(completed('ord-p286-1', 49_900, 'eur')))
  assert.deepEqual(await otherCurrency.json(), {status: 'kept', reason: 'amount-mismatch'})

  const unpaid = await area.send(signed(completed('ord-p286-1', 49_900, 'try', {payment_status: 'unpaid'})))
  assert.deepEqual(await unpaid.json(), {status: 'ignored'})

  const live = await area.send(signed({...completed('ord-p286-1', 49_900), livemode: true}))
  assert.equal(live.status, 400)

  const unknown = await area.send(signed(completed('ord-yok', 49_900)))
  assert.equal(unknown.status, 400)

  assert.equal(area.invoice().status, 'open')
  assert.equal(area.writes(), 0)
})

test('ID-P286 Stripe doğrulayıcısı eksik ayarla kurulmaz', () => {
  const orders = {read: async () => null}
  assert.throws(() => stripeEventVerifier({endpointSecret: SECRET, orders}), TypeError)
  assert.throws(() => stripeEventVerifier({stripe: library.stripe, endpointSecret: 'gizli', orders}), TypeError)
  assert.throws(() => stripeEventVerifier({stripe: library.stripe, endpointSecret: SECRET}), TypeError)
})
