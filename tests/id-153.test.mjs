import assert from 'node:assert/strict'
import test from 'node:test'
import {GRACE_MS, GRACE_TABLE_SQL, OverageGrace, SqlGrace} from '../cloud/grace.mjs'

const DAY = 24 * 60 * 60 * 1000
const FIRST = Date.parse('2026-11-01T09:00:00.000Z')

// Stands in for the database. The first row per customer is kept, as the primary key does.
function memoryStore() {
  const rows = new Map()
  const calls = []
  return {
    rows,
    calls,
    async markFirstOverage({customer, at}) {
      calls.push([customer, at])
      if (!rows.has(customer)) rows.set(customer, {firstOverageAt: at, approvedAt: null})
      return {...rows.get(customer)}
    },
  }
}

function trial(store = memoryStore()) {
  let now = FIRST
  const grace = new OverageGrace({store, now: () => now})
  return {grace, store, setNow: value => { now = value }}
}

test('ID-153 A: a sign-in 29 days after the first overage stays free and keeps the first date', async () => {
  const {grace, setNow} = trial()
  await grace.evaluate({customer: 'acme', overageCents: 500})

  setNow(FIRST + 29 * DAY)
  const result = await grace.evaluate({customer: 'acme', overageCents: 900})

  assert.equal(result.status, 'grace')
  assert.equal(result.chargeCents, 0)
  assert.equal(result.firstOverageAt, FIRST)
  assert.equal(result.graceEndsAt, FIRST + 30 * DAY)
})

test('ID-153 B: after 30 days without approval no debt is created and the panel asks', async () => {
  const {grace, setNow} = trial()
  await grace.evaluate({customer: 'acme', overageCents: 500})

  setNow(FIRST + 30 * DAY)
  const result = await grace.evaluate({customer: 'acme', overageCents: 900})

  assert.deepEqual(result, {
    status: 'approval-required', customer: 'acme', firstOverageAt: FIRST, graceEndsAt: FIRST + GRACE_MS,
    chargeCents: 0, approvalRequired: true,
  })
})

test('ID-153: repeated warnings never reset the first date', async () => {
  const {grace, store, setNow} = trial()
  for (const day of [0, 3, 10, 29]) {
    setNow(FIRST + day * DAY)
    assert.equal((await grace.evaluate({customer: 'acme', overageCents: 100})).firstOverageAt, FIRST)
  }
  assert.equal(store.rows.get('acme').firstOverageAt, FIRST)
})

test('ID-153: no overage records nothing, and only an explicit approval allows a charge', async () => {
  const {grace, store, setNow} = trial()
  assert.deepEqual(await grace.evaluate({customer: 'acme', overageCents: 0}), {status: 'within-limit', customer: 'acme', chargeCents: 0})
  assert.deepEqual(store.calls, [])

  await grace.evaluate({customer: 'acme', overageCents: 500})
  // The panel's approval step writes this. The evaluation never writes it.
  store.rows.get('acme').approvedAt = FIRST + 31 * DAY
  setNow(FIRST + 31 * DAY - 1)
  const pending = await grace.evaluate({customer: 'acme', overageCents: 900})
  assert.equal(pending.status, 'approval-required')
  assert.equal(pending.chargeCents, 0)
  setNow(FIRST + 31 * DAY)
  const result = await grace.evaluate({customer: 'acme', overageCents: 900})
  assert.equal(result.status, 'billable')
  assert.equal(result.chargeCents, 900)
})

test('ID-153: broken input or an unclear store answer is rejected', async () => {
  const {grace, store} = trial()
  await assert.rejects(grace.evaluate({customer: '../x', overageCents: 1}), /Geçersiz müşteri/)
  await assert.rejects(grace.evaluate({customer: 'acme', overageCents: -1}), /Geçersiz aşım tutarı/)
  await assert.rejects(grace.evaluate({customer: 'acme', overageCents: '1'}), /Geçersiz aşım tutarı/)
  assert.deepEqual(store.calls, [])

  const future = trial({markFirstOverage: async () => ({firstOverageAt: FIRST + DAY, approvedAt: null})})
  await assert.rejects(future.grace.evaluate({customer: 'acme', overageCents: 1}), /Geçiş kaydı doğrulanamadı/)
  const vague = trial({markFirstOverage: async () => ({firstOverageAt: 'yesterday', approvedAt: null})})
  await assert.rejects(vague.grace.evaluate({customer: 'acme', overageCents: 1}), /Geçiş kaydı doğrulanamadı/)
  const down = trial({markFirstOverage: async () => { throw new Error('connection reset') }})
  await assert.rejects(down.grace.evaluate({customer: 'acme', overageCents: 1}), /Geçiş deposu yanıt vermedi/)
  const clock = new OverageGrace({store: memoryStore(), now: () => Number.NaN})
  await assert.rejects(clock.evaluate({customer: 'acme', overageCents: 1}), /Geçersiz saat/)
})

test('ID-153: the SQL store inserts once and reads the kept first date', async () => {
  const rows = new Map()
  const statements = []
  // Stands in for a PostgreSQL client such as pg Pool.query(text, values).
  const query = async (text, values) => {
    statements.push([text, values])
    const [customer, at] = values
    if (text.startsWith('INSERT')) {
      if (rows.has(customer)) return {rowCount: 0, rows: []}
      rows.set(customer, {first_overage_ms: String(at), approved_ms: null})
      return {rowCount: 1, rows: []}
    }
    return rows.has(customer) ? {rowCount: 1, rows: [rows.get(customer)]} : {rowCount: 0, rows: []}
  }
  const store = new SqlGrace({query})

  assert.deepEqual(await store.markFirstOverage({customer: 'acme', at: FIRST}), {firstOverageAt: FIRST, approvedAt: null})
  assert.deepEqual(await store.markFirstOverage({customer: 'acme', at: FIRST + 5 * DAY}), {firstOverageAt: FIRST, approvedAt: null})

  assert.match(statements[0][0], /^INSERT INTO idpass_overage_grace \(customer, first_overage_ms\) VALUES \(\$1, \$2\) ON CONFLICT \(customer\) DO NOTHING$/)
  assert.match(GRACE_TABLE_SQL, /customer text PRIMARY KEY/)

  const broken = new SqlGrace({query: async () => ({rowCount: 2})})
  await assert.rejects(broken.markFirstOverage({customer: 'acme', at: FIRST}), /Geçiş kaydı doğrulanamadı/)
})
