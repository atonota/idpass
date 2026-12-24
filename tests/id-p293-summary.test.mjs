import assert from 'node:assert/strict'
import test from 'node:test'
import {DeliveryCostReport} from '../cloud/delivery-cost.mjs'
import {SqlDrafts, draftNumber} from '../cloud/invoices.mjs'
import {deliverySummaryHandler} from '../cloud/delivery-summary.mjs'

// IP-U13: the panel shows paid messages apart from the service draft in one answer.
// All data is made up. Nothing here sends a message, writes an invoice or takes a payment.
const PERIOD = '2026-11'
const NOW = () => Date.parse('2026-12-02T09:00:00Z')
const TARIFF = {sms: {unitPrice: 3, currency: 'USD', approved: true}}
const SESSIONS = {
  'token-a': {subject: 'kisi-a', customer: 'deneme-musteri', permissions: ['billing:read']},
  'token-yetkisiz': {subject: 'kisi-b', customer: 'deneme-musteri', permissions: []},
}

// One send, one retry and one failed delivery. The provider reports the retry twice.
const REPORTS = [
  {messageId: 'g-1', channel: 'sms', status: 'delivered'},
  {messageId: 'y-1', channel: 'sms', status: 'failed'},
  {messageId: 'y-1-r1', retryOf: 'y-1', channel: 'sms', status: 'delivered'},
  {messageId: 'y-1-r1', retryOf: 'y-1', channel: 'sms', status: 'delivered'},
  {messageId: 'b-1', channel: 'sms', status: 'failed'},
]

function savedDraft(customer, month, lines) {
  return {
    customer, month, number: draftNumber(customer, month), currency: 'TRY',
    total: lines.reduce((sum, line) => sum + line.amount, 0),
    lines: JSON.stringify(lines),
  }
}

// The persistent draft table, read through SqlDrafts. Any write fails the test.
function area({rows = [savedDraft('deneme-musteri', PERIOD, [{kind: 'usage', id: 'plan', description: 'Aylık hizmet', amount: 49900}])], reports = REPORTS} = {}) {
  const queries = []
  const asked = []
  const drafts = new SqlDrafts({
    query: async (sql, values) => {
      queries.push(sql)
      assert.match(sql, /^SELECT /, 'taslak deposuna yazılmamalı')
      return {rows: rows.filter(row => row.customer === values[0] && row.month === values[1])}
    },
  })
  const costs = new DeliveryCostReport({
    tariffs: {approved: async query => (asked.push(query), structuredClone(TARIFF))},
    deliveries: {list: async query => (asked.push(query), structuredClone(reports))},
  })
  const session = {check: async token => SESSIONS[token] ?? null}
  return {handler: deliverySummaryHandler({costs, drafts, session, now: NOW}), queries, asked}
}

const get = (query, token = 'token-a') => new Request(`https://panel.test/billing/delivery-summary${query}`, {
  headers: token ? {authorization: `Bearer ${token}`} : {},
})

test('ID-P293-C panel yanıtı ileti giderini hizmet taslağından ayrı ve doğru gösterir', async () => {
  const {handler, queries, asked} = area()
  const response = await handler(get(`?period=${PERIOD}`))
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const body = await response.json()
  assert.deepEqual(body, {
    customer: 'deneme-musteri',
    period: PERIOD,
    service: {
      number: 'TASLAK-2026-11-deneme-musteri', currency: 'TRY', total: 49900,
      lines: [{kind: 'usage', id: 'plan', description: 'Aylık hizmet', amount: 49900}],
    },
    messages: {
      lines: [{channel: 'sms', currency: 'USD', count: 2, unitPrice: 3, amount: 6}],
      totals: [{currency: 'USD', amount: 6}],
    },
  })
  // Customer comes from the session, never from the request.
  assert.deepEqual(asked, [{account: 'deneme-musteri', period: PERIOD}, {account: 'deneme-musteri', period: PERIOD}])
  assert.equal(queries.length, 1)

  // A repeated request shows the same paid amount once more, not twice.
  const again = await (await handler(get(`?period=${PERIOD}`))).json()
  assert.deepEqual(again, body)
})

test('ID-P293-D eksik yetki, başka kurum, başka dönem ve bozuk tutar reddedilir', async () => {
  const {handler, asked} = area()
  assert.equal((await handler(get(`?period=${PERIOD}`, null))).status, 401)
  assert.equal((await handler(get(`?period=${PERIOD}`, 'token-bilinmeyen'))).status, 401)
  assert.equal((await handler(get(`?period=${PERIOD}`, 'token-yetkisiz'))).status, 403)
  // The client cannot pick another organization.
  for (const name of ['customer', 'account', 'organization', 'tenant']) {
    assert.equal((await handler(get(`?period=${PERIOD}&${name}=baska-kurum`))).status, 400)
  }
  // Open, future and malformed periods are refused.
  for (const period of ['2026-12', '2027-01', '2026-13', 'son', '']) {
    assert.equal((await handler(get(`?period=${period}`))).status, 400)
  }
  assert.equal((await handler(get(`?period=${PERIOD}&period=2026-10`))).status, 400)
  assert.equal((await handler(new Request(`https://panel.test/billing/delivery-summary?period=${PERIOD}`, {method: 'POST', headers: {authorization: 'Bearer token-a'}}))).status, 405)
  assert.deepEqual(asked, [])

  // A month without a saved service draft is not shown as zero.
  assert.equal((await handler(get('?period=2026-10'))).status, 404)

  // A broken amount in the draft or in the tariff stops the answer.
  const brokenDraft = area({rows: [{...savedDraft('deneme-musteri', PERIOD, [{kind: 'usage', id: 'plan', description: 'Aylık hizmet', amount: 49900}]), total: 1}]})
  const draftAnswer = await brokenDraft.handler(get(`?period=${PERIOD}`))
  assert.equal(draftAnswer.status, 503)
  assert.deepEqual(await draftAnswer.json(), {error: 'Özet doğrulanamadı'})
  const brokenCost = area({reports: [{messageId: 'g-1', channel: 'whatsapp', status: 'delivered'}]})
  assert.equal((await brokenCost.handler(get(`?period=${PERIOD}`))).status, 503)
})
