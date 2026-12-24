import assert from 'node:assert/strict'
import test from 'node:test'
import {OverageGrace} from '../cloud/grace.mjs'
import {APPROVE_GRACE_SQL, PaidPlanConsent, SqlGraceApproval} from '../cloud/consent.mjs'

// IP-U04: the first paid customer. Isolated trial data only. No real customer, price or payment.
const DAY = 24 * 60 * 60 * 1000
const FIRST = Date.parse('2026-11-01T09:00:00.000Z')
const PRICE = Object.freeze({version: 'pro-2026-12', amount: 49900, currency: 'TRY'})

// Stands in for idpass_overage_grace and idpass_subscriptions. Keys behave as the primary keys do.
function world() {
  let now = FIRST
  const grace = new Map()
  const subscriptions = new Map()
  const approvals = []
  const graceStore = {
    async markFirstOverage({customer, at}) {
      if (!grace.has(customer)) grace.set(customer, {firstOverageAt: at, approvedAt: null})
      return {...grace.get(customer)}
    },
  }
  const consent = new PaidPlanConsent({
    prices: {current: async plan => (plan === 'pro' ? PRICE : null)},
    isAdmin: async ({customer, userId}) => customer === 'acme' && userId === 'ayse',
    store: {
      async activateOnce(row) {
        const key = `${row.customer}\n${row.plan}`
        const created = !subscriptions.has(key)
        if (created) subscriptions.set(key, {...row})
        return {created, subscription: {...subscriptions.get(key)}}
      },
    },
    // Same rule as APPROVE_GRACE_SQL: the first approval after the first overage is kept.
    approvals: {
      async record({customer, approvedAt}) {
        approvals.push([customer, approvedAt])
        const row = grace.get(customer)
        if (row && (row.approvedAt === null || row.approvedAt < row.firstOverageAt) && approvedAt >= row.firstOverageAt) row.approvedAt = approvedAt
      },
    },
    now: () => now,
  })
  const meter = new OverageGrace({store: graceStore, now: () => now})
  return {consent, meter, grace, subscriptions, approvals, setNow: value => { now = value }}
}

const accept = (consent, shown = PRICE) => consent.accept({customer: 'acme', userId: 'ayse', plan: 'pro', shown})

test('ID-P284 A: after the 30 free days the approval is kept with date and price, and only the time after it is charged', async () => {
  const {consent, meter, grace, subscriptions, setNow} = world()
  assert.equal((await meter.evaluate({customer: 'acme', overageCents: 500})).status, 'grace')

  setNow(FIRST + 30 * DAY)
  const asked = await meter.evaluate({customer: 'acme', overageCents: 900})
  assert.equal(asked.status, 'approval-required')
  assert.equal(asked.chargeCents, 0)

  const approvedAt = FIRST + 31 * DAY
  setNow(approvedAt)
  const accepted = await accept(consent)
  assert.equal(accepted.status, 'activated')
  assert.deepEqual(subscriptions.get('acme\npro'), {customer: 'acme', plan: 'pro', priceVersion: 'pro-2026-12', amount: 49900, currency: 'TRY', acceptedBy: 'ayse', acceptedAt: approvedAt})
  assert.equal(grace.get('acme').approvedAt, approvedAt)

  setNow(approvedAt - 1)
  assert.equal((await meter.evaluate({customer: 'acme', overageCents: 900})).chargeCents, 0)
  setNow(approvedAt)
  const billed = await meter.evaluate({customer: 'acme', overageCents: 900})
  assert.equal(billed.status, 'billable')
  assert.equal(billed.chargeCents, 900)
})

test('ID-P284 B: a new overage after the approval starts no second free period, and a repeat click keeps the first date', async () => {
  const {consent, meter, grace, approvals, setNow} = world()
  await meter.evaluate({customer: 'acme', overageCents: 500})
  const approvedAt = FIRST + 31 * DAY
  setNow(approvedAt)
  await accept(consent)

  setNow(FIRST + 65 * DAY)
  assert.equal((await accept(consent)).status, 'already-active')
  assert.equal(grace.get('acme').approvedAt, approvedAt)
  assert.deepEqual(approvals, [['acme', approvedAt], ['acme', approvedAt]])

  const later = await meter.evaluate({customer: 'acme', overageCents: 300})
  assert.equal(later.status, 'billable')
  assert.equal(later.chargeCents, 300)
  assert.equal(later.firstOverageAt, FIRST)
})

test('ID-P284: an old price records no approval, so no charge appears', async () => {
  const {consent, meter, approvals, setNow} = world()
  await meter.evaluate({customer: 'acme', overageCents: 500})
  setNow(FIRST + 31 * DAY)
  await assert.rejects(accept(consent, {version: 'pro-2026-11', amount: 39900, currency: 'TRY'}), /Onaylanan fiyat güncel değil/)
  assert.deepEqual(approvals, [])
  const result = await meter.evaluate({customer: 'acme', overageCents: 900})
  assert.equal(result.status, 'approval-required')
  assert.equal(result.chargeCents, 0)
})

test('ID-P284: an approval store failure is reported and the SQL store writes the kept approval once', async () => {
  const failing = new PaidPlanConsent({
    prices: {current: async () => PRICE},
    isAdmin: async () => true,
    store: {activateOnce: async row => ({created: true, subscription: {...row}})},
    approvals: {record: async () => { throw new Error('reset') }},
    now: () => FIRST,
  })
  await assert.rejects(accept(failing), /Onay kaydı yanıt vermedi/)
  assert.throws(() => new PaidPlanConsent({prices: {current: async () => PRICE}, isAdmin: async () => true, store: {activateOnce: async () => ({})}, approvals: {}}), /Geçersiz onay deposu/)

  const statements = []
  const sql = new SqlGraceApproval({query: async (text, values) => { statements.push([text, values]); return {rowCount: 1} }})
  await sql.record({customer: 'acme', approvedAt: FIRST})
  assert.deepEqual(statements, [[APPROVE_GRACE_SQL, ['acme', FIRST]]])
  assert.match(APPROVE_GRACE_SQL, /^UPDATE idpass_overage_grace SET approved_ms = \$2 WHERE customer = \$1 AND \$2 >= first_overage_ms AND \(approved_ms IS NULL OR approved_ms < first_overage_ms\)$/)
  await assert.rejects(new SqlGraceApproval({query: async () => ({rowCount: 2})}).record({customer: 'acme', approvedAt: FIRST}), /Onay kaydı doğrulanamadı/)
  await assert.rejects(sql.record({customer: '../x', approvedAt: FIRST}), /Geçersiz müşteri/)
})
