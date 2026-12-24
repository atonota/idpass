import assert from 'node:assert/strict'
import test from 'node:test'
import {BUDGETS_TABLE_SQL, SpendingLimit, SqlBudgets} from '../cloud/limits.mjs'

// The server's own tables. A request never names its customer or its price.
const CLIENTS = new Map([['acme-web', 'acme'], ['beta-web', 'beta']])
const PRICES = new Map([['sms-code', 200], ['free-check', 0]])

// Stands in for the database. The check and the decrease happen in one step,
// as one UPDATE with a row lock does.
function memoryStore(budgets) {
  const rows = new Map(Object.entries(budgets))
  const calls = []
  return {
    rows,
    calls,
    async reserve({customer, cents}) {
      calls.push([customer, cents])
      if (!rows.has(customer)) throw new Error('Müşteri bütçesi bulunamadı')
      const remaining = rows.get(customer)
      const accepted = remaining >= cents
      if (accepted) rows.set(customer, remaining - cents)
      await new Promise(resolve => setImmediate(resolve))
      return {accepted, remaining: rows.get(customer)}
    },
  }
}

function trial(store = memoryStore({acme: 200, beta: 1000})) {
  const limit = new SpendingLimit({customerOf: id => CLIENTS.get(id) ?? null, priceOf: name => PRICES.get(name) ?? null, store})
  return {limit, store}
}

test('ID-152 A: a 200 cent request on a 200 cent budget is accepted and leaves zero', async () => {
  const {limit, store} = trial()

  const result = await limit.reserve({clientId: 'acme-web', service: 'sms-code'})

  assert.deepEqual(result, {status: 'accepted', customer: 'acme', service: 'sms-code', cents: 200, remaining: 0})
  assert.equal(store.rows.get('acme'), 0)
})

test('ID-152 B: two 200 cent requests at the same moment charge only once', async () => {
  const {limit, store} = trial()

  const results = await Promise.all([
    limit.reserve({clientId: 'acme-web', service: 'sms-code'}),
    limit.reserve({clientId: 'acme-web', service: 'sms-code'}),
  ])

  assert.deepEqual(results.map(result => result.status).sort(), ['accepted', 'limit-reached'])
  assert.ok(results.every(result => result.remaining === 0))
  assert.equal(store.rows.get('acme'), 0)
})

test('ID-152: the request cannot name its customer, price or budget', async () => {
  const {limit, store} = trial()
  await limit.reserve({clientId: 'acme-web', service: 'sms-code', customer: 'beta', cents: 1, remaining: 9999})

  assert.equal(store.rows.get('acme'), 0)
  assert.equal(store.rows.get('beta'), 1000)
  assert.deepEqual(store.calls, [['acme', 200]])
})

test('ID-152: broken input or an unclear store answer is rejected, never accepted', async () => {
  const {limit, store} = trial()
  await assert.rejects(limit.reserve({clientId: 'unknown', service: 'sms-code'}), /Bilinmeyen müşteri uygulaması/)
  await assert.rejects(limit.reserve({clientId: 'acme-web', service: 'gift'}), /Bilinmeyen ücretli hizmet/)
  await assert.rejects(limit.reserve({clientId: 'acme-web', service: 'free-check'}), /Geçersiz tutar/)
  await assert.rejects(limit.reserve({clientId: '../x', service: 'sms-code'}), /Geçersiz istek/)
  await assert.rejects(limit.reserve(null), /Geçersiz istek/)
  assert.deepEqual(store.calls, [])

  await assert.rejects(trial(memoryStore({})).limit.reserve({clientId: 'acme-web', service: 'sms-code'}), /Müşteri bütçesi bulunamadı/)
  const vague = trial({reserve: async () => ({accepted: 'yes', remaining: 0})})
  await assert.rejects(vague.limit.reserve({clientId: 'acme-web', service: 'sms-code'}), /Bütçe kaydı doğrulanamadı/)
  const negative = trial({reserve: async () => ({accepted: true, remaining: -200})})
  await assert.rejects(negative.limit.reserve({clientId: 'acme-web', service: 'sms-code'}), /Bütçe kaydı doğrulanamadı/)
  const down = trial({reserve: async () => { throw new Error('connection reset') }})
  await assert.rejects(down.limit.reserve({clientId: 'acme-web', service: 'sms-code'}), /Bütçe deposu yanıt vermedi/)
})

test('ID-152: the SQL store takes the price in one conditional UPDATE', async () => {
  const budgets = new Map([['acme', 200]])
  const statements = []
  // Stands in for a PostgreSQL client such as pg Pool.query(text, values).
  const query = async (text, values) => {
    statements.push([text, values])
    const [customer, price] = values
    if (text.startsWith('UPDATE')) {
      if (!budgets.has(customer) || budgets.get(customer) < price) return {rowCount: 0, rows: []}
      budgets.set(customer, budgets.get(customer) - price)
      return {rowCount: 1, rows: [{remaining_cents: String(budgets.get(customer))}]}
    }
    if (!budgets.has(customer)) return {rowCount: 0, rows: []}
    return {rowCount: 1, rows: [{remaining_cents: String(budgets.get(customer))}]}
  }
  const {limit} = trial(new SqlBudgets({query}))

  const results = await Promise.all([
    limit.reserve({clientId: 'acme-web', service: 'sms-code'}),
    limit.reserve({clientId: 'acme-web', service: 'sms-code'}),
  ])
  assert.deepEqual(results.map(result => result.status).sort(), ['accepted', 'limit-reached'])
  assert.equal(budgets.get('acme'), 0)

  const [update, values] = statements[0]
  assert.match(update, /^UPDATE idpass_budgets SET remaining_cents = remaining_cents - \$2 WHERE customer = \$1 AND remaining_cents >= \$2 RETURNING remaining_cents$/)
  assert.deepEqual(values, ['acme', 200])
  assert.match(BUDGETS_TABLE_SQL, /CHECK \(remaining_cents >= 0\)/)

  await assert.rejects(new SqlBudgets({query}).reserve({customer: 'beta', cents: 200}), /Müşteri bütçesi bulunamadı/)
  const broken = new SqlBudgets({query: async () => ({rowCount: 2})})
  await assert.rejects(broken.reserve({customer: 'acme', cents: 200}), /Bütçe kaydı doğrulanamadı/)
})
