// ID-P295 (IP-U15): an approved corporate connection shows as one invoice line.
// The extras below have the shape that connection_charges() in
// control/idpass_cloud/connections.py returns. Test data only, no real customer.
import assert from 'node:assert/strict'
import test from 'node:test'
import {MonthlyDrafts} from '../cloud/invoices.mjs'

const NOW = Date.parse('2026-12-02T09:00:00.000Z')
const APPROVED_AT = Date.parse('2026-11-20T12:00:00.000Z')
const CONNECTION = {id: 'ada-sso', description: 'Kurumsal bağlantı ada-sso', amount: 4900, approval: {by: 'admin-row', at: APPROVED_AT}}

function drafts(extras) {
  const rows = new Map()
  const store = {
    async find({customer, month}) { return structuredClone(rows.get(`${customer}\n${month}`) ?? null) },
    async saveOnce(draft) {
      const key = `${draft.customer}\n${draft.month}`
      const created = !rows.has(key)
      if (created) rows.set(key, structuredClone(draft))
      return {created, draft: structuredClone(rows.get(key))}
    },
  }
  return new MonthlyDrafts({usage: {charges: async () => []}, extras: {list: async () => structuredClone(extras)}, store, currency: 'USD', now: () => NOW})
}

test('ID-P295 A: an approved connection is one line, also when the month is closed again', async () => {
  const monthly = drafts([CONNECTION])
  const first = await monthly.close({customer: 'ada', month: '2026-11'})
  const second = await monthly.close({customer: 'ada', month: '2026-11'})
  assert.deepEqual(first.draft.lines, [{kind: 'extra', id: 'ada-sso', description: 'Kurumsal bağlantı ada-sso', amount: 4900, approvedBy: 'admin-row', approvedAt: APPROVED_AT}])
  assert.equal(first.draft.total, 4900)
  assert.deepEqual(second.draft, first.draft)
})

test('ID-P295 B: a connection that was not set up adds no charge', async () => {
  // connection_charges() leaves out an unverified row. A row without approval is excluded here too.
  const {draft, excluded} = await drafts([{...CONNECTION, approval: null}]).close({customer: 'ada', month: '2026-11'})
  assert.deepEqual(draft.lines, [])
  assert.equal(draft.total, 0)
  assert.deepEqual(excluded, ['ada-sso'])
})
