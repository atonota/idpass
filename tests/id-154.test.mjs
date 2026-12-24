import assert from 'node:assert/strict'
import test from 'node:test'
import {LEVELS, NOTICES_TABLE_SQL, SqlNotices, UsageThresholds} from '../cloud/thresholds.mjs'

const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const PLANS = new Map([['acme', 100], ['beta', 1000]])

// Stands in for the database. The key check and the insert happen in one step, as a primary key does.
function memoryStore() {
  const rows = new Set()
  const calls = []
  return {
    rows,
    calls,
    async claimOnce({customer, month, level}) {
      calls.push([customer, month, level])
      const key = `${customer}\n${month}\n${level}`
      const added = !rows.has(key)
      rows.add(key)
      await new Promise(resolve => setImmediate(resolve))
      return added
    },
  }
}

function trial({store = memoryStore(), totals = new Map([['acme', 69]]), now = NOW} = {}) {
  const usage = {total: async ({customer}) => totals.get(customer) ?? 0}
  const thresholds = new UsageThresholds({usage, limitOf: name => PLANS.get(name) ?? null, store, now: () => now})
  return {thresholds, store, totals}
}

const levels = result => result.notices.map(notice => notice.level)

test('ID-154 A: a jump from 69 to 91 percent gives the 70 and 90 notices once each', async () => {
  const {thresholds, totals, store} = trial()
  assert.deepEqual(levels(await thresholds.check({customer: 'acme'})), [])

  totals.set('acme', 91)
  const result = await thresholds.check({customer: 'acme'})

  assert.deepEqual(result.notices, [{customer: 'acme', month: '2026-12', level: 70}, {customer: 'acme', month: '2026-12', level: 90}])
  assert.equal(store.rows.size, 2)
})

test('ID-154 B: reading the same total again creates no new notice', async () => {
  const {thresholds, totals, store} = trial()
  totals.set('acme', 91)
  await thresholds.check({customer: 'acme'})

  assert.deepEqual(levels(await thresholds.check({customer: 'acme'})), [])
  // Two checks at the same moment still give no new notice.
  const again = await Promise.all([thresholds.check({customer: 'acme'}), thresholds.check({customer: 'acme'})])
  assert.deepEqual(again.flatMap(levels), [])
  assert.equal(store.rows.size, 2)
})

test('ID-154: 100 percent is the third level, and a new month starts again', async () => {
  const store = memoryStore()
  const totals = new Map([['acme', 100]])
  assert.deepEqual(levels(await trial({store, totals}).thresholds.check({customer: 'acme'})), [70, 90, 100])
  const january = await trial({store, totals, now: Date.parse('2027-01-02T00:00:00.000Z')}).thresholds.check({customer: 'acme'})
  assert.deepEqual(levels(january), [70, 90, 100])
  assert.equal(january.month, '2027-01')
  assert.deepEqual(LEVELS, [70, 90, 100])
})

test('ID-154: two checks at the same moment share one set of notices', async () => {
  const {thresholds, totals} = trial()
  totals.set('acme', 95)
  const results = await Promise.all([thresholds.check({customer: 'acme'}), thresholds.check({customer: 'acme'})])
  assert.deepEqual(results.flatMap(levels).sort(), [70, 90])
})

test('ID-154: broken input or an unclear answer is rejected, never reported', async () => {
  const {thresholds, store} = trial()
  await assert.rejects(thresholds.check({customer: 'unknown'}), /Bilinmeyen müşteri planı/)
  await assert.rejects(thresholds.check({customer: '../x'}), /Geçersiz müşteri/)
  assert.deepEqual(store.calls, [])

  const odd = new UsageThresholds({usage: {total: async () => -1}, limitOf: () => 100, store: memoryStore(), now: () => NOW})
  await assert.rejects(odd.check({customer: 'acme'}), /Kullanım toplamı doğrulanamadı/)
  const down = new UsageThresholds({usage: {total: async () => { throw new Error('reset') }}, limitOf: () => 100, store: memoryStore(), now: () => NOW})
  await assert.rejects(down.check({customer: 'acme'}), /Kullanım kaynağı yanıt vermedi/)
  const zero = new UsageThresholds({usage: {total: async () => 5}, limitOf: () => 0, store: memoryStore(), now: () => NOW})
  await assert.rejects(zero.check({customer: 'acme'}), /Geçersiz kullanım sınırı/)
  const vague = new UsageThresholds({usage: {total: async () => 95}, limitOf: () => 100, store: {claimOnce: async () => 1}, now: () => NOW})
  await assert.rejects(vague.check({customer: 'acme'}), /Bildirim kaydı doğrulanamadı/)
  const lost = new UsageThresholds({usage: {total: async () => 95}, limitOf: () => 100, store: {claimOnce: async () => { throw new Error('reset') }}, now: () => NOW})
  await assert.rejects(lost.check({customer: 'acme'}), /Bildirim deposu yanıt vermedi/)
})

test('ID-154: the SQL store inserts each notice once and lets the primary key decide', async () => {
  const keys = new Set()
  const statements = []
  // Stands in for a PostgreSQL client such as pg Pool.query(text, values).
  const query = async (text, values) => {
    statements.push([text, values])
    const key = values.join('\n')
    if (keys.has(key)) return {rowCount: 0, rows: []}
    keys.add(key)
    return {rowCount: 1, rows: []}
  }
  const totals = new Map([['acme', 91]])
  const {thresholds} = trial({store: new SqlNotices({query}), totals})

  assert.deepEqual(levels(await thresholds.check({customer: 'acme'})), [70, 90])
  assert.deepEqual(levels(await thresholds.check({customer: 'acme'})), [])
  assert.match(statements[0][0], /^INSERT INTO idpass_usage_notices \(customer, month, level\) VALUES \(\$1, \$2, \$3\) ON CONFLICT DO NOTHING$/)
  assert.deepEqual(statements[0][1], ['acme', '2026-12', 70])
  assert.match(NOTICES_TABLE_SQL, /PRIMARY KEY \(customer, month, level\)/)

  const broken = new SqlNotices({query: async () => ({rowCount: 2})})
  await assert.rejects(broken.claimOnce({customer: 'acme', month: '2026-12', level: 70}), /Bildirim kaydı doğrulanamadı/)
  await assert.rejects(broken.claimOnce({customer: 'acme', month: '2026-12', level: 80}), /Geçersiz eşik/)
})
