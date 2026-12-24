import assert from 'node:assert/strict'
import test from 'node:test'
import {DRAFTS_TABLE_SQL, MonthlyDrafts, SqlDrafts} from '../cloud/invoices.mjs'

const NOW = Date.parse('2026-12-02T09:00:00.000Z')
const APPROVED_AT = Date.parse('2026-11-20T12:00:00.000Z')

const USAGE = [{id: 'mau', description: 'Aylık etkin kullanıcı', amount: 120000}]
const EXTRAS = [
  {id: 'sms-pack', description: 'SMS paketi', amount: 15000, approval: {by: 'ayse', at: APPROVED_AT}},
  {id: 'support', description: 'Öncelikli destek', amount: 90000, approval: null},
]

// Stands in for the database. The key check and the insert happen in one step, as a primary key does.
function memoryStore() {
  const rows = new Map()
  const saves = []
  return {
    rows,
    saves,
    async find({customer, month}) {
      const found = rows.get(`${customer}\n${month}`)
      return found ? structuredClone(found) : null
    },
    async saveOnce(draft) {
      saves.push(draft)
      const key = `${draft.customer}\n${draft.month}`
      const created = !rows.has(key)
      if (created) rows.set(key, structuredClone(draft))
      await new Promise(resolve => setImmediate(resolve))
      return {created, draft: structuredClone(rows.get(key))}
    },
  }
}

function trial({store = memoryStore(), usage = USAGE, extras = EXTRAS, now = NOW} = {}) {
  const reads = []
  const drafts = new MonthlyDrafts({
    usage: {charges: async query => { reads.push(['usage', query]); return structuredClone(usage) }},
    extras: {list: async query => { reads.push(['extras', query]); return structuredClone(extras) }},
    store,
    now: () => now,
  })
  return {drafts, store, reads}
}

test('ID-156 A: closing the same month twice returns the same draft number and total', async () => {
  const {drafts, store, reads} = trial()
  const first = await drafts.close({customer: 'acme', month: '2026-11'})
  const second = await drafts.close({customer: 'acme', month: '2026-11'})

  assert.equal(first.status, 'created')
  assert.equal(second.status, 'existing')
  assert.equal(first.draft.number, 'TASLAK-2026-11-acme')
  assert.equal(second.draft.number, first.draft.number)
  assert.equal(second.draft.total, first.draft.total)
  assert.equal(first.draft.total, 135000)
  assert.equal(store.rows.size, 1)
  // The second closing reads the saved draft and does not add the debt again.
  assert.equal(reads.length, 2)
})

test('ID-156 A: two closings at the same moment share one draft', async () => {
  const {drafts, store} = trial()
  const results = await Promise.all([drafts.close({customer: 'acme', month: '2026-11'}), drafts.close({customer: 'acme', month: '2026-11'})])
  assert.deepEqual(results.map(result => result.status).sort(), ['created', 'existing'])
  assert.equal(results[0].draft.number, results[1].draft.number)
  assert.equal(results[0].draft.total, results[1].draft.total)
  assert.equal(store.rows.size, 1)
})

test('ID-156 B: an extra service without approval never enters the draft', async () => {
  const {drafts} = trial()
  const {draft, excluded} = await drafts.close({customer: 'acme', month: '2026-11'})

  assert.deepEqual(draft.lines, [
    {kind: 'usage', id: 'mau', description: 'Aylık etkin kullanıcı', amount: 120000},
    {kind: 'extra', id: 'sms-pack', description: 'SMS paketi', amount: 15000, approvedBy: 'ayse', approvedAt: APPROVED_AT},
  ])
  assert.equal(draft.total, 135000)
  assert.deepEqual(excluded, ['support'])
})

test('ID-156: an approval that is broken or later than the closing does not count', async () => {
  const extras = [
    {id: 'late', description: 'Geç onay', amount: 100, approval: {by: 'ayse', at: NOW + 1}},
    {id: 'nobody', description: 'Kimsiz onay', amount: 100, approval: {by: '', at: APPROVED_AT}},
    {id: 'text', description: 'Yazı onay', amount: 100, approval: 'yes'},
  ]
  const {draft, excluded} = await trial({extras}).drafts.close({customer: 'acme', month: '2026-11'})
  assert.equal(draft.total, 120000)
  assert.deepEqual(excluded, ['late', 'nobody', 'text'])
})

test('ID-156: broken input or an unclear answer is rejected, never drafted', async () => {
  const {drafts, store} = trial()
  await assert.rejects(drafts.close({customer: 'acme', month: '2026-12'}), /Ay henüz kapanmadı/)
  await assert.rejects(drafts.close({customer: 'acme', month: '2026-13'}), /Geçersiz ay/)
  await assert.rejects(drafts.close({customer: '../x', month: '2026-11'}), /Geçersiz müşteri/)
  assert.deepEqual(store.saves, [])

  await assert.rejects(trial({usage: [{id: 'mau', description: 'x', amount: 1.5}]}).drafts.close({customer: 'acme', month: '2026-11'}), /Kullanım satırı doğrulanamadı/)
  await assert.rejects(trial({usage: [...USAGE, ...USAGE]}).drafts.close({customer: 'acme', month: '2026-11'}), /Kullanım satırı doğrulanamadı/)
  await assert.rejects(trial({extras: [{id: 'x', description: 'x', amount: -5, approval: {by: 'ayse', at: APPROVED_AT}}]}).drafts.close({customer: 'acme', month: '2026-11'}), /Ek hizmet satırı doğrulanamadı/)
  await assert.rejects(trial({extras: {}}).drafts.close({customer: 'acme', month: '2026-11'}), /Ek hizmet satırı doğrulanamadı/)

  const down = new MonthlyDrafts({usage: {charges: async () => { throw new Error('reset') }}, extras: {list: async () => []}, store: memoryStore(), now: () => NOW})
  await assert.rejects(down.close({customer: 'acme', month: '2026-11'}), /Kullanım kaynağı yanıt vermedi/)
  const lost = trial({store: {find: async () => null, saveOnce: async () => { throw new Error('reset') }}})
  await assert.rejects(lost.drafts.close({customer: 'acme', month: '2026-11'}), /Taslak deposu yanıt vermedi/)
  const vague = trial({store: {find: async () => null, saveOnce: async draft => ({created: true, draft: {...draft, total: 1}})}})
  await assert.rejects(vague.drafts.close({customer: 'acme', month: '2026-11'}), /Taslak kaydı doğrulanamadı/)
})

test('ID-156: the SQL store keeps one draft per customer and month', async () => {
  const rows = new Map()
  const statements = []
  // Stands in for a PostgreSQL client such as pg Pool.query(text, values).
  const query = async (text, values) => {
    statements.push([text, values])
    const key = `${values[0]}\n${values[1]}`
    if (text.startsWith('INSERT')) {
      if (rows.has(key)) return {rowCount: 0, rows: []}
      rows.set(key, values)
      return {rowCount: 1, rows: []}
    }
    const found = rows.get(key)
    if (!found) return {rowCount: 0, rows: []}
    const [customer, month, number, currency, total, lines] = found
    // jsonb comes back parsed and bigint comes back as a string.
    return {rowCount: 1, rows: [{customer, month, number, currency, total: String(total), lines: JSON.parse(lines)}]}
  }
  const {drafts} = trial({store: new SqlDrafts({query})})

  const first = await drafts.close({customer: 'acme', month: '2026-11'})
  const second = await drafts.close({customer: 'acme', month: '2026-11'})
  assert.equal(first.status, 'created')
  assert.equal(second.status, 'existing')
  assert.deepEqual(second.draft, first.draft)
  assert.ok(statements.some(([text]) => /^INSERT INTO idpass_invoice_drafts .* ON CONFLICT DO NOTHING$/.test(text)))
  assert.match(DRAFTS_TABLE_SQL, /PRIMARY KEY \(customer, month\)/)

  const broken = new SqlDrafts({query: async () => ({rowCount: 2, rows: []})})
  await assert.rejects(trial({store: broken}).drafts.close({customer: 'acme', month: '2026-11'}), /Taslak kaydı doğrulanamadı/)
})

test('ID-156 dönem sonrası onay önceki ayın faturasına girmez', async () => {
  const approval = {by: 'ayse', at: Date.parse('2026-12-01T00:00:00Z')}
  const {drafts} = trial({extras: [{...EXTRAS[0], approval}]})
  const {draft, excluded} = await drafts.close({customer: 'acme', month: '2026-11'})
  assert.equal(draft.total, 120000)
  assert.deepEqual(excluded, ['sms-pack'])
})

test('IP-U08 Ay sonundaki onay bir kez faturaya girer. Yeni ayın onayı toplamı değiştirmez.', async () => {
  const boundary = Date.UTC(2026, 11, 1)
  const extras = [
    {...EXTRAS[0], approval: {by: 'ayse', at: boundary - 1}},
    {...EXTRAS[1], approval: {by: 'ayse', at: boundary}},
  ]
  const {drafts, store} = trial({extras})
  const closing = {customer: 'acme', month: '2026-11'}
  const first = await drafts.close(closing)
  assert.deepEqual(first.excluded, ['support'])
  assert.equal(first.draft.total, 135000)
  assert.deepEqual(first.draft.lines.map(row => row.id), ['mau', 'sms-pack'])
  extras[1].approval.at += 1000
  const repeated = await drafts.close(closing)
  assert.deepEqual(repeated.draft, first.draft)
  assert.equal(store.rows.size, 1)
  assert.equal(store.saves.length, 1)
})
