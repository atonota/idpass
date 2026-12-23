import assert from 'node:assert/strict'
import {createHmac} from 'node:crypto'
import test from 'node:test'
import {CHECKOUTS_TABLE_SQL, CheckoutSessions, signOffer, SqlCheckouts, StripeTestCheckout} from '../cloud/checkout.mjs'

const SECRET = Buffer.alloc(32, 7)
const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const OFFER = Object.freeze({orderId: 'ord-1', customer: 'acme', plan: 'pro', amount: 49900, currency: 'TRY', expiresAt: NOW + 15 * 60_000})
const tick = () => new Promise(resolve => setImmediate(resolve))

// Stands in for the database. The key check and the insert happen in one step, as a primary key does.
function memoryStore() {
  const rows = new Map()
  const calls = []
  let now = NOW
  let sequence = 0
  return {
    rows,
    calls,
    advance(ms) { now += ms },
    async claim(row) {
      calls.push(['claim', row.orderId])
      const current = rows.get(row.orderId)
      const retryExpired = current && now - current.first >= 23 * 60 * 60_000
      if (current && (current.sessionId || retryExpired || !(current.until <= now) ||
          ['customer', 'plan', 'amount', 'currency'].some(k => current[k] !== row[k]))) {
        return {claimed: false, row: {...current}, retryExpired}
      }
      const leaseId = 'lease-' + ++sequence
      rows.set(row.orderId, {...row, sessionId: null, url: null, first: current?.first ?? now, until: now + 60_000, leaseId})
      await tick()
      return {claimed: true, leaseId}
    },
    async save({orderId, sessionId, url, leaseId}) {
      calls.push(['save', orderId])
      const row = rows.get(orderId)
      if (!row || row.sessionId || row.leaseId !== leaseId) return false
      Object.assign(row, {sessionId, url})
      return true
    },
    async release({orderId, leaseId}) {
      calls.push(['release', orderId])
      const row = rows.get(orderId)
      if (row?.sessionId === null && row.leaseId === leaseId) Object.assign(row, {leaseId: null, until: now})
    },
  }
}

function testProvider({fail = 0} = {}) {
  const calls = []
  return {
    mode: 'test',
    calls,
    async createSession(args) {
      calls.push(args)
      await tick()
      if (calls.length <= fail) throw new Error('reset')
      return {id: 'cs_test_a1', url: 'https://checkout.example.test/cs_test_a1'}
    },
  }
}

function trial({store = memoryStore(), provider = testProvider(), now = NOW} = {}) {
  return {checkout: new CheckoutSessions({secret: SECRET, provider, store, now: () => now}), store, provider}
}

const offer = signOffer({secret: SECRET, payload: OFFER})

// Signs any payload with the right key. signOffer refuses broken payloads, so this builds them for the checks.
function rawSign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`
}

test('ID-211 A: the same valid order twice creates one trial session at the provider', async () => {
  const {checkout, provider, store} = trial()
  const parallel = await Promise.all([checkout.open({customer: 'acme', offer}), checkout.open({customer: 'acme', offer})])
  const later = await checkout.open({customer: 'acme', offer})

  assert.equal(provider.calls.length, 1)
  assert.deepEqual(provider.calls[0], {orderId: 'ord-1', plan: 'pro', amount: 49900, currency: 'TRY', idempotencyKey: 'idpass-checkout-ord-1'})
  assert.equal(parallel[0].url, 'https://checkout.example.test/cs_test_a1')
  assert.equal(parallel[1].url, parallel[0].url)
  assert.equal(later.status, 'existing')
  assert.equal(later.url, parallel[0].url)
  assert.equal(store.rows.size, 1)

  // A second server with the same database returns the saved address too.
  const other = trial({store})
  assert.equal((await other.checkout.open({customer: 'acme', offer})).url, parallel[0].url)
  assert.equal(other.provider.calls.length, 0)
})

test('ID-211 B: a changed amount breaks the signature and the provider is never called', async () => {
  const {checkout, provider, store} = trial()
  const [, signature] = offer.split('.')
  const changed = Buffer.from(JSON.stringify({...OFFER, amount: 100})).toString('base64url')

  await assert.rejects(checkout.open({customer: 'acme', offer: `${changed}.${signature}`}), /Teklif imzası geçersiz/)
  const otherKey = signOffer({secret: Buffer.alloc(32, 8), payload: {...OFFER, amount: 100}})
  await assert.rejects(checkout.open({customer: 'acme', offer: otherKey}), /Teklif imzası geçersiz/)
  assert.equal(provider.calls.length, 0)
  assert.deepEqual(store.calls, [])
})

test('ID-211: an offer for someone else, an old offer or broken input is rejected', async () => {
  const {checkout, provider, store} = trial()
  await assert.rejects(checkout.open({customer: 'beta', offer}), /Teklif bu müşteriye ait değil/)
  await assert.rejects(trial({now: OFFER.expiresAt}).checkout.open({customer: 'acme', offer}), /Teklifin süresi doldu/)
  await assert.rejects(checkout.open({customer: 'acme', offer: 'abc'}), /Teklif imzası geçersiz/)
  await assert.rejects(checkout.open({customer: 'acme', offer: rawSign({...OFFER, card: '4242'})}), /Teklif doğrulanamadı/)
  await assert.rejects(checkout.open({customer: 'acme', offer: rawSign({...OFFER, amount: 0})}), /Teklif doğrulanamadı/)
  assert.throws(() => signOffer({secret: SECRET, payload: {...OFFER, amount: 0}}), /Teklif doğrulanamadı/)
  assert.equal(provider.calls.length, 0)
  assert.deepEqual(store.calls, [])

  assert.throws(() => new CheckoutSessions({secret: SECRET, provider: {...testProvider(), mode: 'live'}, store: memoryStore()}), /Yalnız test ödeme sağlayıcısı/)
  assert.throws(() => new CheckoutSessions({secret: Buffer.alloc(8), provider: testProvider(), store: memoryStore()}), /Geçersiz teklif anahtarı/)
})

test('ID-211: a provider failure frees the order, and a retry uses the same idempotency key', async () => {
  const {checkout, provider, store} = trial({provider: testProvider({fail: 1})})
  await assert.rejects(checkout.open({customer: 'acme', offer}), /Ödeme sağlayıcısı yanıt vermedi/)
  assert.equal(store.rows.get('ord-1').leaseId, null)
  assert.equal((await checkout.open({customer: 'acme', offer})).status, 'created')
  assert.deepEqual(provider.calls.map(call => call.idempotencyKey), ['idpass-checkout-ord-1', 'idpass-checkout-ord-1'])

  const odd = trial({provider: {mode: 'test', createSession: async () => ({id: 'x', url: 'http://pay.example.test/'})}})
  await assert.rejects(odd.checkout.open({customer: 'acme', offer}), /Ödeme oturumu doğrulanamadı/)
  assert.equal(odd.store.rows.get('ord-1').leaseId, null)

  // Another server is still waiting for the provider. Nothing is opened twice.
  const busy = memoryStore()
  busy.rows.set('ord-1', {...OFFER, sessionId: null, url: null})
  const waiting = trial({store: busy})
  await assert.rejects(waiting.checkout.open({customer: 'acme', offer}), /Ödeme oturumu hazırlanıyor/)
  assert.equal(waiting.provider.calls.length, 0)

  const clash = memoryStore()
  clash.rows.set('ord-1', {...OFFER, amount: 100, sessionId: 'cs_test_z', url: 'https://checkout.example.test/z'})
  await assert.rejects(trial({store: clash}).checkout.open({customer: 'acme', offer}), /Sipariş başka bir teklifle kayıtlı/)
})

test('ID-211: the Stripe adapter works only with a test key and sends the idempotency key', async () => {
  const requests = []
  const fetch = async (url, options) => {
    requests.push([url, options])
    return {status: 200, json: async () => ({id: 'cs_test_a1', url: 'https://checkout.stripe.com/c/pay/cs_test_a1'})}
  }
  const stripe = new StripeTestCheckout({secretKey: 'sk_test_abc', successUrl: 'https://app.example.test/ok', cancelUrl: 'https://app.example.test/back', fetch})
  assert.equal(stripe.mode, 'test')
  const session = await stripe.createSession({orderId: 'ord-1', plan: 'pro', amount: 49900, currency: 'TRY', idempotencyKey: 'idpass-checkout-ord-1'})

  assert.deepEqual(session, {id: 'cs_test_a1', url: 'https://checkout.stripe.com/c/pay/cs_test_a1'})
  const [url, options] = requests[0]
  assert.equal(url, 'https://api.stripe.com/v1/checkout/sessions')
  assert.equal(options.headers['Idempotency-Key'], 'idpass-checkout-ord-1')
  const body = new URLSearchParams(options.body)
  assert.equal(body.get('mode'), 'payment')
  assert.equal(body.get('client_reference_id'), 'ord-1')
  assert.equal(body.get('line_items[0][price_data][unit_amount]'), '49900')
  assert.equal(body.get('line_items[0][price_data][currency]'), 'try')

  assert.throws(() => new StripeTestCheckout({secretKey: 'sk_live_abc', successUrl: 'https://a.test/', cancelUrl: 'https://a.test/', fetch}), /Yalnız test anahtarı/)
  const live = new StripeTestCheckout({secretKey: 'sk_test_abc', successUrl: 'https://a.test/', cancelUrl: 'https://a.test/', fetch: async () => ({status: 200, json: async () => ({id: 'cs_live_a1', url: 'https://checkout.stripe.com/x'})})})
  await assert.rejects(live.createSession({orderId: 'ord-1', plan: 'pro', amount: 1, currency: 'TRY', idempotencyKey: 'k'}), /Ödeme oturumu doğrulanamadı/)
})

test('ID-211: the SQL store claims an order once and saves the session address once', async () => {
  const rows = new Map()
  const statements = []
  const query = async (text, values) => {
    statements.push([text, values])
    if (text.startsWith('INSERT')) {
      if (rows.has(values[0])) return {rowCount: 0, rows: []}
      rows.set(values[0], {order_id: values[0], customer: values[1], plan: values[2], amount: String(values[3]), currency: values[4], session_id: null, url: null, lease_id: values[5]})
      return {rowCount: 1, rows: []}
    }
    if (text.startsWith('UPDATE')) {
      const row = rows.get(values[0])
      if (!row || row.session_id || row.lease_id !== values[3]) return {rowCount: 0, rows: []}
      Object.assign(row, {session_id: values[1], url: values[2]})
      return {rowCount: 1, rows: []}
    }
    return {rowCount: 1, rows: [rows.get(values[0])]}
  }
  const {checkout} = trial({store: new SqlCheckouts({query})})
  assert.equal((await checkout.open({customer: 'acme', offer})).status, 'created')
  assert.equal((await checkout.open({customer: 'acme', offer})).status, 'existing')
  assert.match(statements[0][0], /ON CONFLICT \(order_id\) DO UPDATE/)
  assert.match(statements[0][0], /lease_until <= statement_timestamp/)
  assert.match(statements[0][0], /first_attempt_at > statement_timestamp.*interval '23 hours'/)
  assert.match(statements[1][0], /lease_id = \$4/)
  assert.match(CHECKOUTS_TABLE_SQL, /order_id text PRIMARY KEY/)
})

test('ID-211: a lost save response retries the same provider request without another payment session', async () => {
  const store = memoryStore()
  const sessions = new Map()
  let calls = 0
  const provider = {mode: 'test', async createSession({idempotencyKey}) {
    calls++
    if (!sessions.has(idempotencyKey)) sessions.set(idempotencyKey, {id: 'cs_test_a1', url: 'https://checkout.example.test/recovered'})
    return sessions.get(idempotencyKey)
  }}
  const save = store.save
  store.save = async () => { throw new Error('offline') }
  await assert.rejects(trial({store, provider}).checkout.open({customer: 'acme', offer}), /Ödeme deposu yanıt vermedi/)
  store.save = save
  const result = await trial({store, provider}).checkout.open({customer: 'acme', offer})
  assert.equal(result.url, 'https://checkout.example.test/recovered')
  assert.equal(calls, 2)
  assert.deepEqual([...sessions.keys()], ['idpass-checkout-ord-1'])
})

test('ID-211: a crashed worker loses its lease and cannot overwrite or release its successor', async () => {
  const store = memoryStore()
  const first = await store.claim(OFFER)
  const {checkout, provider} = trial({store})
  await assert.rejects(checkout.open({customer: 'acme', offer}), /hazırlanıyor/)
  store.advance(60_000)
  const conflict = signOffer({secret: SECRET, payload: {...OFFER, amount: 99}})
  await assert.rejects(checkout.open({customer: 'acme', offer: conflict}), /başka bir teklifle/)
  assert.equal(provider.calls.length, 0)
  const next = await store.claim(OFFER)
  assert.equal(next.claimed, true)
  await store.release({orderId: OFFER.orderId, leaseId: first.leaseId})
  assert.equal(await store.save({orderId: OFFER.orderId, leaseId: first.leaseId, sessionId: 'old', url: 'https://checkout.example.test/old'}), false)
  assert.equal(store.rows.get(OFFER.orderId).leaseId, next.leaseId)
  store.advance(60_000)
  const results = await Promise.allSettled([checkout.open({customer: 'acme', offer}), trial({store, provider}).checkout.open({customer: 'acme', offer})])
  assert.equal(results.filter(result => result.status === 'fulfilled').length, 1)
  assert.equal(provider.calls.length, 1)
  assert.equal(provider.calls[0].idempotencyKey, 'idpass-checkout-ord-1')
})

test('ID-211: an ambiguous order cannot restart beyond the safe provider retry window', async () => {
  const store = memoryStore()
  await store.claim(OFFER)
  const later = 23 * 60 * 60_000
  store.advance(later)
  const {checkout, provider} = trial({store, now: NOW + later})
  const renewed = signOffer({secret: SECRET, payload: {...OFFER, expiresAt: OFFER.expiresAt + later}})
  await assert.rejects(checkout.open({customer: 'acme', offer: renewed}), /sipariş kaydını kontrol edin/)
  assert.equal(provider.calls.length, 0)
})

test('ID-211: a committed save with a lost response survives release and skips the provider', async () => {
  const store = memoryStore()
  const save = store.save
  store.save = async args => {
    await save(args)
    throw new Error('response lost')
  }
  const {checkout, provider} = trial({store})
  await assert.rejects(checkout.open({customer: 'acme', offer}), /Ödeme deposu yanıt vermedi/)
  assert.equal((await checkout.open({customer: 'acme', offer})).status, 'existing')
  assert.equal(provider.calls.length, 1)
})

test('ID-211: the longest order id fits Stripe’s 255 character key limit with the prefix', async () => {
  const orderId = 'z'.repeat(128)
  const keys = []
  const provider = new StripeTestCheckout({
    secretKey: 'sk_test_abc', successUrl: 'https://app.example.test/ok', cancelUrl: 'https://app.example.test/back',
    fetch: async (_, options) => {
      keys.push(options.headers['Idempotency-Key'])
      return {status: 200, json: async () => ({id: 'cs_test_1', url: 'https://checkout.stripe.com/c/pay/cs_test_1'})}
    },
  })
  const signed = signOffer({secret: SECRET, payload: {...OFFER, orderId}})
  await trial({provider}).checkout.open({customer: 'acme', offer: signed})
  assert.deepEqual(keys, ['idpass-checkout-' + orderId])
})
