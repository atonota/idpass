// ID-P295 (IP-U15) bridge: the real Python producer feeds the real JavaScript consumer.
// Python runs activate_for_admin() and connection_charges() from control/idpass_cloud/connections.py
// on the in-memory test site of control/tests/test_id_p295.py. Its JSON output goes unchanged
// into MonthlyDrafts (cloud/invoices.mjs). Test data only: no Frappe, no network, no real customer.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {MonthlyDrafts} from '../cloud/invoices.mjs'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const PYTHON = process.env.IDPASS_PYTHON || 'python3'
const NOW = Date.parse('2026-12-02T09:00:00.000Z')

// "ada" approves one working connection twice. "bora" has a connection that was enabled
// without approval and one that was never set up. Prints connection_charges() per organization.
const PRODUCER = String.raw`
import json, sys, types
sys.path.insert(0, sys.argv[1])
try:
    import pytest
except ImportError:
    sys.modules["pytest"] = types.ModuleType("pytest")
from control.idpass_cloud.connections import activate_for_admin, connection_charges
from control.tests.test_id_p295 import APPROVED_AT, directory, site

f = site({"ada-sso": directory()})
f.db.rows["Idpass Organization"]["bora"] = {"owner_user": "ayse"}
f.db.rows["Idpass Organization Member"]["bora-admin"] = {"organization": "bora", "user": "ayse", "role": "Admin"}
f.db.rows["Idpass Directory Connection"]["bora-old"] = {"organization": "bora", "verified": 1, "enabled": 1}
f.db.rows["Idpass Directory Connection"]["bora-sso"] = {"organization": "bora", "verified": 0, "enabled": 0}

activate_for_admin(f, "ada", "ada-sso", now=lambda: APPROVED_AT)
activate_for_admin(f, "ada", "ada-sso", now=lambda: APPROVED_AT + 5000)
try:
    activate_for_admin(f, "bora", "bora-sso", now=lambda: APPROVED_AT)
    refused = False
except PermissionError:
    refused = True

print(json.dumps({"approvedAt": APPROVED_AT, "refused": refused,
                  "ada": connection_charges(f, "ada"), "bora": connection_charges(f, "bora")}))
`

function produce() {
  return JSON.parse(execFileSync(PYTHON, ['-I', '-c', PRODUCER, ROOT], {encoding: 'utf8'}))
}

function drafts(produced) {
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
  const extras = {list: async ({customer}) => structuredClone(produced[customer] ?? [])}
  return new MonthlyDrafts({usage: {charges: async () => []}, extras, store, currency: 'USD', now: () => NOW})
}

test('ID-P295 bridge A: an approved organization gets one invoice line from the real Python output', async () => {
  const produced = produce()
  const monthly = drafts(produced)
  const first = await monthly.close({customer: 'ada', month: '2026-11'})
  const second = await monthly.close({customer: 'ada', month: '2026-11'})

  assert.equal(first.status, 'created')
  assert.deepEqual(first.excluded, [])
  assert.equal(first.draft.lines.length, 1)
  const [row] = first.draft.lines
  assert.equal(row.kind, 'extra')
  assert.equal(row.id, 'ada-sso')
  assert.equal(row.description, 'Kurumsal bağlantı ada-sso')
  assert.equal(row.amount, 4900)
  assert.equal(row.approvedBy, 'admin-row')
  // The repeated activation did not move the approval moment.
  assert.equal(row.approvedAt, produced.approvedAt)
  assert.equal(first.draft.total, 4900)
  assert.equal(second.status, 'existing')
  assert.deepEqual(second.draft, first.draft)
})

test('ID-P295 bridge B: an organization without an approved, working connection gets no charge', async () => {
  const produced = produce()
  assert.equal(produced.refused, true)
  assert.deepEqual(produced.bora, [])

  const {status, draft, excluded} = await drafts(produced).close({customer: 'bora', month: '2026-11'})
  assert.equal(status, 'created')
  assert.deepEqual(draft.lines, [])
  assert.equal(draft.total, 0)
  assert.deepEqual(excluded, [])
})
