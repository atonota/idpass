import assert from 'node:assert/strict'
import test from 'node:test'
import {GRACE_MS, OverageGrace} from '../cloud/grace.mjs'

// IP-B43: the free limit is passed. No charge may appear without an explicit approval.
const DAY = 24 * 60 * 60 * 1000
const FIRST = Date.parse('2026-11-01T09:00:00.000Z')

// Isolated trial store. The first row per customer is kept, as the primary key does.
function memoryStore() {
  const rows = new Map()
  return {
    rows,
    async markFirstOverage({customer, at}) {
      if (!rows.has(customer)) rows.set(customer, {firstOverageAt: at, approvedAt: null})
      return {...rows.get(customer)}
    },
  }
}

function trial() {
  const store = memoryStore()
  let now = FIRST - DAY
  const grace = new OverageGrace({store, now: () => now})
  return {grace, store, setNow: value => { now = value }}
}

test('ID-P255 A: before the first overage nothing is charged, 30 days later the panel shows the limit and asks', async () => {
  const {grace, store, setNow} = trial()

  assert.deepEqual(await grace.evaluate({customer: 'acme', overageCents: 0}), {status: 'within-limit', customer: 'acme', chargeCents: 0})
  assert.equal(store.rows.size, 0)

  setNow(FIRST)
  assert.equal((await grace.evaluate({customer: 'acme', overageCents: 400})).chargeCents, 0)

  setNow(FIRST + 30 * DAY)
  assert.deepEqual(await grace.evaluate({customer: 'acme', overageCents: 900}), {
    status: 'approval-required', customer: 'acme', firstOverageAt: FIRST, graceEndsAt: FIRST + GRACE_MS,
    chargeCents: 0, approvalRequired: true,
  })
})

test('ID-P255 B: an approval dated before the first overage does not unlock a charge after it', async () => {
  const {grace, store, setNow} = trial()
  setNow(FIRST)
  await grace.evaluate({customer: 'acme', overageCents: 400})

  // A stale approval, older than the first overage, is not the approval the panel asked for.
  store.rows.get('acme').approvedAt = FIRST - DAY
  setNow(FIRST + 30 * DAY)
  const result = await grace.evaluate({customer: 'acme', overageCents: 900})

  assert.equal(result.chargeCents, 0)
  assert.equal(result.status, 'approval-required')
  assert.equal(result.approvalRequired, true)
})
