import assert from 'node:assert/strict'
import test from 'node:test'
import {PaidPlanConsent, SqlSubscriptions, SUBSCRIPTIONS_TABLE_SQL} from '../cloud/consent.mjs'

const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const CURRENT = Object.freeze({version: 'pro-2026-12', amount: 49900, currency: 'TRY'})
const PRICES = new Map([['pro', CURRENT]])
const ADMINS = new Set(['acme\nayse'])

// Stands in for the database. The key check and the insert happen in one step, as a primary key does.
function memoryStore() {
  const rows = new Map()
  const calls = []
  return {
    rows,
    calls,
    async activateOnce(row) {
      calls.push(row)
      const key = `${row.customer}\n${row.plan}`
      const created = !rows.has(key)
      if (created) rows.set(key, {...row})
      await new Promise(resolve => setImmediate(resolve))
      return {created, subscription: {...rows.get(key)}}
    },
  }
}

function trial({store = memoryStore(), prices = PRICES, isAdmin} = {}) {
  const consent = new PaidPlanConsent({
    prices: {current: async plan => prices.get(plan) ?? null},
    isAdmin: isAdmin ?? (async ({customer, userId}) => ADMINS.has(`${customer}\n${userId}`)),
    store,
    now: () => NOW,
  })
  return {consent, store}
}

const accept = (consent, shown = CURRENT, extra = {}) => consent.accept({customer: 'acme', userId: 'ayse', plan: 'pro', shown, ...extra})

test('ID-155 A: an administrator accepts the current price and one subscription opens for the plan', async () => {
  const {consent, store} = trial()
  const first = await accept(consent)

  assert.equal(first.status, 'activated')
  assert.deepEqual(first.subscription, {customer: 'acme', plan: 'pro', priceVersion: 'pro-2026-12', amount: 49900, currency: 'TRY', acceptedBy: 'ayse', acceptedAt: NOW})

  const again = await accept(consent)
  const parallel = await Promise.all([accept(consent), accept(consent)])
  assert.equal(again.status, 'already-active')
  assert.deepEqual(parallel.map(result => result.status), ['already-active', 'already-active'])
  assert.equal(store.rows.size, 1)
})

test('ID-155 A: two clicks at the same moment still open a single subscription', async () => {
  const {consent, store} = trial()
  const results = await Promise.all([accept(consent), accept(consent)])
  assert.deepEqual(results.map(result => result.status).sort(), ['activated', 'already-active'])
  assert.equal(store.rows.size, 1)
})

test('ID-155 B: an acceptance of an old price version starts no new tariff', async () => {
  const {consent, store} = trial()
  await assert.rejects(accept(consent, {version: 'pro-2026-11', amount: 39900, currency: 'TRY'}), /Onaylanan fiyat güncel değil/)
  // Same version name with another amount is not the shown price either.
  await assert.rejects(accept(consent, {version: 'pro-2026-12', amount: 39900, currency: 'TRY'}), /Onaylanan fiyat güncel değil/)
  await assert.rejects(accept(consent, {version: 'pro-2026-12', amount: 49900, currency: 'USD'}), /Onaylanan fiyat güncel değil/)
  assert.deepEqual(store.calls, [])
})

test('ID-155: only an administrator may start a paid plan, and unclear answers are rejected', async () => {
  const {consent, store} = trial()
  await assert.rejects(consent.accept({customer: 'acme', userId: 'mehmet', plan: 'pro', shown: CURRENT}), /Yalnız yönetici ücretli planı başlatabilir/)
  await assert.rejects(consent.accept({customer: 'beta', userId: 'ayse', plan: 'pro', shown: CURRENT}), /Yalnız yönetici ücretli planı başlatabilir/)
  await assert.rejects(accept(consent, CURRENT, {plan: 'gold'}), /Bilinmeyen plan/)
  await assert.rejects(accept(consent, CURRENT, {customer: '../x'}), /Geçersiz müşteri/)
  await assert.rejects(accept(consent, {version: 'pro-2026-12', amount: '49900', currency: 'TRY'}), /Gösterilen fiyat geçersiz/)
  await assert.rejects(accept(consent, null), /Gösterilen fiyat geçersiz/)
  assert.deepEqual(store.calls, [])

  await assert.rejects(accept(trial({isAdmin: async () => 'yes'}).consent), /Yetki doğrulanamadı/)
  await assert.rejects(accept(trial({isAdmin: async () => { throw new Error('reset') }}).consent), /Yetki kaynağı yanıt vermedi/)
  await assert.rejects(accept(trial({prices: new Map([['pro', {version: 'pro-2026-12', amount: 0, currency: 'TRY'}]])}).consent, {version: 'pro-2026-12', amount: 1, currency: 'TRY'}), /Fiyat doğrulanamadı/)
  await assert.rejects(accept(trial({store: {activateOnce: async () => { throw new Error('reset') }}}).consent), /Abonelik deposu yanıt vermedi/)
  await assert.rejects(accept(trial({store: {activateOnce: async () => ({created: 1})}}).consent), /Abonelik kaydı doğrulanamadı/)
  const other = {activateOnce: async row => ({created: true, subscription: {...row, priceVersion: 'pro-2026-11'}})}
  await assert.rejects(accept(trial({store: other}).consent), /Abonelik kaydı doğrulanamadı/)
})

test('ID-155: the SQL store inserts once and reads the existing subscription back', async () => {
  const rows = new Map()
  const statements = []
  // Stands in for a PostgreSQL client such as pg Pool.query(text, values).
  const query = async (text, values) => {
    statements.push([text, values])
    if (text.startsWith('INSERT')) {
      const key = `${values[0]}\n${values[1]}`
      if (rows.has(key)) return {rowCount: 0, rows: []}
      rows.set(key, values)
      return {rowCount: 1, rows: []}
    }
    const found = rows.get(`${values[0]}\n${values[1]}`)
    // PostgreSQL returns bigint columns as strings.
    const [customer, plan, price_version, amount, currency, accepted_by, accepted_at] = found
    return {rowCount: 1, rows: [{customer, plan, price_version, amount: String(amount), currency, accepted_by, accepted_at: String(accepted_at)}]}
  }
  const {consent} = trial({store: new SqlSubscriptions({query})})

  assert.equal((await accept(consent)).status, 'activated')
  const again = await accept(consent)
  assert.equal(again.status, 'already-active')
  assert.equal(again.subscription.acceptedAt, NOW)
  assert.equal(again.subscription.amount, 49900)
  assert.match(statements[0][0], /^INSERT INTO idpass_subscriptions .* ON CONFLICT DO NOTHING$/)
  assert.deepEqual(statements[0][1], ['acme', 'pro', 'pro-2026-12', 49900, 'TRY', 'ayse', NOW])
  assert.match(SUBSCRIPTIONS_TABLE_SQL, /PRIMARY KEY \(customer, plan\)/)

  const broken = new SqlSubscriptions({query: async () => ({rowCount: 2})})
  await assert.rejects(accept(trial({store: broken}).consent), /Abonelik kaydı doğrulanamadı/)
})
