import assert from 'node:assert/strict'
import test from 'node:test'
import {CheckoutSessions, signOffer, StripeLiveCheckout, StripeTestCheckout} from '../cloud/checkout.mjs'

// Only fake keys and a fake fetch are used here. No real Stripe account is reached.
const SECRET = Buffer.alloc(32, 9)
const NOW = Date.parse('2026-12-24T10:00:00.000Z')
const OFFER = Object.freeze({orderId: 'ord-p285', customer: 'acme', plan: 'pro', amount: 49900, currency: 'TRY', expiresAt: NOW + 15 * 60_000})
const URLS = Object.freeze({successUrl: 'https://app.example.test/ok', cancelUrl: 'https://app.example.test/back'})

function memoryStore() {
  const rows = new Map()
  return {
    async claim(row) {
      if (rows.has(row.orderId)) return {claimed: false, row: {...rows.get(row.orderId)}, retryExpired: false}
      rows.set(row.orderId, {...row, sessionId: null, url: null, leaseId: 'lease-1'})
      return {claimed: true, leaseId: 'lease-1'}
    },
    async save({orderId, sessionId, url, leaseId}) {
      const row = rows.get(orderId)
      if (!row || row.sessionId || row.leaseId !== leaseId) return false
      Object.assign(row, {sessionId, url})
      return true
    },
    async release() {},
  }
}

function recordingFetch(session) {
  const calls = []
  const fetch = async (url, init) => {
    calls.push({url, init})
    return {status: 200, json: async () => session}
  }
  return {fetch, calls}
}

test('ID-P285 A: an approved live configuration returns the provider payment page', async () => {
  const {fetch, calls} = recordingFetch({id: 'cs_live_a1', livemode: true, url: 'https://checkout.stripe.com/c/pay/cs_live_a1'})
  const provider = new StripeLiveCheckout({secretKey: 'sk_live_fake123', ...URLS, fetch})
  assert.equal(provider.mode, 'live')
  const checkout = new CheckoutSessions({secret: SECRET, provider, store: memoryStore(), now: () => NOW, liveApproved: true})

  const result = await checkout.open({customer: 'acme', offer: signOffer({secret: SECRET, payload: OFFER})})

  assert.deepEqual(result, {status: 'created', orderId: 'ord-p285', sessionId: 'cs_live_a1', url: 'https://checkout.stripe.com/c/pay/cs_live_a1'})
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, 'https://api.stripe.com/v1/checkout/sessions')
  assert.equal(calls[0].init.headers.Authorization, 'Bearer sk_live_fake123')
  assert.equal(calls[0].init.headers['Idempotency-Key'], 'idpass-checkout-ord-p285')
  // The existing test class still works and still says test.
  assert.equal(new StripeTestCheckout({secretKey: 'sk_test_abc', ...URLS, fetch}).mode, 'test')
})

test('ID-P285 B: mixed test and live accounts send no request', async () => {
  const {fetch, calls} = recordingFetch({id: 'cs_live_a1', livemode: true, url: 'https://checkout.stripe.com/c/pay/cs_live_a1'})
  const offer = signOffer({secret: SECRET, payload: OFFER})

  // A test key in the live class is refused before any request.
  assert.throws(() => new StripeLiveCheckout({secretKey: 'sk_test_abc', ...URLS, fetch}), /Yalnız canlı anahtar/)
  // A restricted or unknown key is refused too.
  assert.throws(() => new StripeLiveCheckout({secretKey: 'rk_live_abc', ...URLS, fetch}), /Yalnız canlı anahtar/)
  // A live provider without approval is refused.
  const live = new StripeLiveCheckout({secretKey: 'sk_live_fake123', ...URLS, fetch})
  assert.throws(() => new CheckoutSessions({secret: SECRET, provider: live, store: memoryStore(), now: () => NOW}), /Yalnız test ödeme sağlayıcısı/)
  // Live approval with a test provider is a mixed setup and is refused.
  const testProvider = new StripeTestCheckout({secretKey: 'sk_test_abc', ...URLS, fetch})
  assert.throws(() => new CheckoutSessions({secret: SECRET, provider: testProvider, store: memoryStore(), now: () => NOW, liveApproved: true}), /Test ve canlı/)
  // A fake object that claims live mode but is not the live class is refused.
  const pretender = {mode: 'live', createSession: async () => ({id: 'cs_live_x', url: 'https://checkout.stripe.com/x'})}
  assert.throws(() => new CheckoutSessions({secret: SECRET, provider: pretender, store: memoryStore(), now: () => NOW, liveApproved: true}), /Geçersiz ödeme sağlayıcısı/)
  assert.equal(calls.length, 0)

  // A test session answered to a live key is not shown to the customer.
  // CheckoutSessions reports every provider error with one message.
  const testAnswer = recordingFetch({id: 'cs_test_a1', livemode: false, url: 'https://checkout.stripe.com/c/pay/cs_test_a1'})
  const mixed = new CheckoutSessions({
    secret: SECRET, provider: new StripeLiveCheckout({secretKey: 'sk_live_fake123', ...URLS, fetch: testAnswer.fetch}),
    store: memoryStore(), now: () => NOW, liveApproved: true,
  })
  await assert.rejects(mixed.open({customer: 'acme', offer}), /Ödeme sağlayıcısı yanıt vermedi/)
  assert.equal(testAnswer.calls.length, 1)
})
