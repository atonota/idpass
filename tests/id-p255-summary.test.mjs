import assert from 'node:assert/strict'
import test from 'node:test'
import {GRACE_MS, OverageGrace, SqlGrace} from '../cloud/grace.mjs'
import {SqlMonthlyUsers} from '../cloud/unique.mjs'
import {FREE_LIMIT, PERMISSION, graceSummaryHandler} from '../cloud/grace-summary.mjs'

// IP-B43: the panel receives the free limit, current usage, approval requirement and charge in one server answer.
// Only isolated trial data is used. No live account, payment or customer data is touched.
const DAY = 24 * 60 * 60 * 1000
const FIRST = Date.parse('2026-11-01T09:00:00.000Z')
const ENDPOINT = 'https://panel.idpass.test/billing/grace-summary'

const PLANS = new Map([
  ['deneme-kurum', FREE_LIMIT],
  ['ikinci-kurum', FREE_LIMIT],
])

const SESSIONS = {
  'token-okuma': {subject: 'kisi-1', customer: 'deneme-kurum', permissions: [PERMISSION]},
  'token-ikinci': {subject: 'kisi-2', customer: 'ikinci-kurum', permissions: [PERMISSION]},
  'token-yetkisiz': {subject: 'kisi-3', customer: 'deneme-kurum', permissions: ['users:read']},
  'token-plansiz': {subject: 'kisi-4', customer: 'yabanci-kurum', permissions: [PERMISSION]},
  'token-kapali': {active: false, subject: 'kisi-1', customer: 'deneme-kurum', permissions: [PERMISSION]},
  'token-celiskili': {subject: 'kisi-5', customer: 'deneme-kurum', organization: 'ikinci-kurum', permissions: [PERMISSION]},
}

function trial({
  counts = new Map([
    ['deneme-kurum\n2026-10', 9_500],
    ['deneme-kurum\n2026-11', 12_000],
    ['deneme-kurum\n2026-12', 14_500],
    ['ikinci-kurum\n2026-12', 300],
  ]),
  limitOf = customer => PLANS.get(customer) ?? null,
  priceOf,
  session,
} = {}) {
  let now = FIRST - DAY
  const graceRows = new Map()
  const sqlCalls = []

  // Stands in for PostgreSQL behind SqlMonthlyUsers and SqlGrace.
  // Any attempt to write an approval, subscription, invoice or checkout fails the test.
  const query = async (sql, values) => {
    sqlCalls.push([sql, values])
    assert.doesNotMatch(
      sql,
      /approved_ms\s*=|idpass_subscriptions|idpass_invoice_drafts|idpass_checkouts|UPDATE\s+idpass_monthly_users|INSERT\s+INTO\s+idpass_monthly_users/i,
      'özet uç noktası onay veya ödeme yazmamalı',
    )
    if (sql.startsWith('SELECT count(*) AS total FROM idpass_monthly_users')) {
      const [customer, month] = values
      return {rows: [{total: String(counts.get(`${customer}\n${month}`) ?? 0)}]}
    }
    if (sql.startsWith('INSERT INTO idpass_overage_grace')) {
      const [customer, at] = values
      if (graceRows.has(customer)) return {rowCount: 0, rows: []}
      graceRows.set(customer, {first_overage_ms: String(at), approved_ms: null})
      return {rowCount: 1, rows: []}
    }
    if (sql.startsWith('SELECT first_overage_ms, approved_ms FROM idpass_overage_grace')) {
      const [customer] = values
      return graceRows.has(customer) ? {rowCount: 1, rows: [graceRows.get(customer)]} : {rowCount: 0, rows: []}
    }
    throw new Error(`Beklenmeyen SQL: ${sql}`)
  }

  const usage = new SqlMonthlyUsers({query})
  const grace = new OverageGrace({store: new SqlGrace({query}), now: () => now})
  const checkSession = session ?? {check: async token => SESSIONS[token] ?? null}
  const handler = graceSummaryHandler({
    grace,
    usage,
    session: checkSession,
    limitOf,
    ...(priceOf === undefined ? {} : {priceOf}),
    now: () => now,
  })
  return {
    handler,
    counts,
    graceRows,
    sqlCalls,
    setNow: value => { now = value },
  }
}

function get(queryOrPath = '', {token = 'token-okuma', headers = {}, method = 'GET', url} = {}) {
  const all = {...headers}
  if (token !== null && all.authorization === undefined) all.authorization = `Bearer ${token}`
  const target = url ?? `${ENDPOINT}${queryOrPath}`
  return new Request(target, {method, headers: all})
}

test('ID-P255-C ilk aşım öncesinde, ilk aşımda ve 30 gün sonrasında panel özeti sınırı ve onay gereğini doğru sunar', async () => {
  const {handler, graceRows, setNow} = trial()

  // Before the first overage: within free limit, zero charge, no grace row opened.
  const before = await handler(get())
  assert.equal(before.status, 200)
  assert.equal(before.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await before.json(), {
    customer: 'deneme-kurum',
    month: '2026-10',
    status: 'within-limit',
    limit: 10_000,
    usage: 9_500,
    overage: 0,
    overageCents: 0,
    chargeCents: 0,
    approvalRequired: false,
    firstOverageAt: null,
    graceEndsAt: null,
  })
  assert.equal(graceRows.size, 0)

  // At the first overage: 30-day free grace starts, charge stays zero, case-insensitive Bearer works.
  setNow(FIRST)
  const first = await handler(get('', {token: null, headers: {authorization: 'bEaReR  token-okuma'}}))
  assert.equal(first.status, 200)
  assert.deepEqual(await first.json(), {
    customer: 'deneme-kurum',
    month: '2026-11',
    status: 'grace',
    limit: 10_000,
    usage: 12_000,
    overage: 2_000,
    overageCents: 400,
    chargeCents: 0,
    approvalRequired: false,
    firstOverageAt: FIRST,
    graceEndsAt: FIRST + GRACE_MS,
  })
  assert.equal(graceRows.get('deneme-kurum').approved_ms, null)

  // 30 days after the first overage without approval: panel shows approvalRequired and charge stays zero.
  setNow(FIRST + 30 * DAY)
  const expired = await handler(get())
  assert.equal(expired.status, 200)
  const expiredBody = await expired.json()
  assert.deepEqual(expiredBody, {
    customer: 'deneme-kurum',
    month: '2026-12',
    status: 'approval-required',
    limit: 10_000,
    usage: 14_500,
    overage: 4_500,
    overageCents: 900,
    chargeCents: 0,
    approvalRequired: true,
    firstOverageAt: FIRST,
    graceEndsAt: FIRST + GRACE_MS,
  })

  // Repeated panel loads keep the first overage date, write no approval and create no charge.
  assert.deepEqual(await (await handler(get())).json(), expiredBody)
  assert.equal(graceRows.get('deneme-kurum').approved_ms, null)

  // Another organization's session only ever sees its own usage and limit.
  const other = await handler(get('', {token: 'token-ikinci'}))
  assert.equal(other.status, 200)
  assert.deepEqual(await other.json(), {
    customer: 'ikinci-kurum',
    month: '2026-12',
    status: 'within-limit',
    limit: 10_000,
    usage: 300,
    overage: 0,
    overageCents: 0,
    chargeCents: 0,
    approvalRequired: false,
    firstOverageAt: null,
    graceEndsAt: null,
  })

  // Only after a separate server-side approval row exists at or after firstOverageAt does OverageGrace report a charge.
  graceRows.get('deneme-kurum').approved_ms = String(FIRST + 31 * DAY)
  setNow(FIRST + 31 * DAY)
  const approvedBody = await (await handler(get())).json()
  assert.equal(approvedBody.status, 'billable')
  assert.equal(approvedBody.approvalRequired, false)
  assert.equal(approvedBody.chargeCents, 900)
})

test('ID-P255-D geçersiz oturum, yanlış kurum, istemci verisi ve eski onay reddedilir veya ücreti sıfır tutar', async () => {
  const {handler, counts, graceRows, sqlCalls, setNow} = trial()

  // Invalid or unauthenticated sessions return 401 before touching any store.
  for (const request of [
    get('', {token: null}),
    get('', {token: 'sahte-token'}),
    get('', {token: 'token-kapali'}),
    get('', {token: null, headers: {authorization: 'Basic ZGVuZW1lOnNpaHJl'}}),
    get('', {token: null, headers: {authorization: 'Bearer token-okuma fazladan'}}),
  ]) {
    const response = await handler(request)
    assert.equal(response.status, 401)
    assert.deepEqual(await response.json(), {error: 'Giriş gerekli'})
  }

  // Missing billing:read, conflicting session org or unknown customer plan returns 403.
  assert.equal((await handler(get('', {token: 'token-yetkisiz'}))).status, 403)
  assert.equal((await handler(get('', {token: 'token-celiskili'}))).status, 403)
  assert.equal((await handler(get('', {token: 'token-plansiz'}))).status, 403)
  assert.equal(sqlCalls.length, 0)

  // Client cannot transmit organization, usage, price or approval via query or header.
  for (const query of [
    '?customer=ikinci-kurum',
    '?customer=deneme-kurum',
    '?organization=ikinci-kurum',
    '?tenant=ikinci-kurum',
    '?account=ikinci-kurum',
  ]) {
    const response = await handler(get(query))
    assert.equal(response.status, 400)
    assert.deepEqual(await response.json(), {error: 'Kurum istemciden seçilemez'})
  }
  for (const header of ['x-idpass-tenant', 'x-customer', 'x-organization', 'x-account']) {
    const response = await handler(get('', {headers: {[header]: 'ikinci-kurum'}}))
    assert.equal(response.status, 400)
    assert.deepEqual(await response.json(), {error: 'Kurum istemciden seçilemez'})
  }
  for (const query of ['?usage=0', '?limit=999999', '?free_limit=999999', '?overage=0']) {
    const response = await handler(get(query))
    assert.equal(response.status, 400)
    assert.deepEqual(await response.json(), {error: 'Kullanım istemciden iletilemez'})
  }
  for (const query of ['?price=0', '?overageCents=0', '?chargeCents=0', '?plan=pro', '?amount=0']) {
    const response = await handler(get(query))
    assert.equal(response.status, 400)
    assert.deepEqual(await response.json(), {error: 'Fiyat istemciden iletilemez'})
  }
  for (const query of ['?approved=true', '?approvedAt=1700000000000', '?approvalRequired=false']) {
    const response = await handler(get(query))
    assert.equal(response.status, 400)
    assert.deepEqual(await response.json(), {error: 'Onay istemciden iletilemez'})
  }
  assert.equal((await handler(get('', {headers: {'x-usage': '0'}}))).status, 400)
  assert.equal((await handler(get('', {headers: {'x-price': '0'}}))).status, 400)
  assert.equal((await handler(get('', {headers: {'x-approved': 'true'}}))).status, 400)
  assert.equal((await handler(get('?beklenmeyen=1'))).status, 400)
  assert.equal((await handler(get('', {method: 'POST'}))).status, 405)
  assert.equal((await handler(get('', {url: 'https://panel.idpass.test/billing/other'}))).status, 404)
  assert.equal(sqlCalls.length, 0)

  // Even a 1-account overage (10,001 > 10,000) starts grace, and a stale pre-overage approval unlocks no charge after 30 days.
  counts.set('deneme-kurum\n2026-11', 10_001)
  counts.set('deneme-kurum\n2026-12', 10_001)
  setNow(FIRST)
  const tinyFirst = await (await handler(get())).json()
  assert.equal(tinyFirst.status, 'grace')
  assert.equal(tinyFirst.overage, 1)
  assert.equal(tinyFirst.overageCents, 0)
  assert.equal(tinyFirst.chargeCents, 0)

  // Simulate a stale approval older than the first overage stored earlier in the database.
  graceRows.get('deneme-kurum').approved_ms = String(FIRST - DAY)
  setNow(FIRST + 30 * DAY)
  const staleAfter30 = await (await handler(get())).json()
  assert.equal(staleAfter30.status, 'approval-required')
  assert.equal(staleAfter30.approvalRequired, true)
  assert.equal(staleAfter30.chargeCents, 0)

  // Broken upstream services fail closed with 503 and never expose internal error details.
  const downSession = trial({session: {check: async () => { throw new Error('introspection reset') }}})
  const sessionResp = await downSession.handler(get())
  assert.equal(sessionResp.status, 503)
  assert.deepEqual(await sessionResp.json(), {error: 'Oturum doğrulanamadı'})

  const badLimit = trial({limitOf: () => 0})
  assert.equal((await badLimit.handler(get())).status, 503)

  const badPrice = trial({priceOf: () => 0})
  badPrice.setNow(FIRST)
  const priceResp = await badPrice.handler(get())
  assert.equal(priceResp.status, 503)
  assert.deepEqual(await priceResp.json(), {error: 'Özet doğrulanamadı'})

  assert.throws(() => graceSummaryHandler({grace: {}, usage: {total() {}}, session: {check() {}}}), /Geçersiz geçiş/)
  assert.throws(() => graceSummaryHandler({grace: new OverageGrace({store: {markFirstOverage() {}}}), usage: {}, session: {check() {}}}), /Geçersiz kullanım/)
  assert.throws(() => graceSummaryHandler({grace: new OverageGrace({store: {markFirstOverage() {}}}), usage: {total() {}}, session: {}}), /Geçersiz oturum/)
})

test('ID-P255 panel and quote agree at each rounding boundary', async () => {
  const {quoteMonthly} = await import('../cloud/quote.mjs')
  for (const extra of [1, 2, 3, 5, 6, 7, 8]) {
    const retainedUsers = FREE_LIMIT + extra
    const {usageCents} = quoteMonthly({retainedUsers, branding: false, connections: 0})
    const {handler, setNow, graceRows} = trial({counts: new Map([
      ['deneme-kurum\n2026-11', retainedUsers],
      ['deneme-kurum\n2026-12', retainedUsers],
    ])})
    setNow(FIRST)
    const initial = await handler(get())
    assert.equal(initial.status, 200)
    assert.equal((await initial.json()).overageCents, usageCents)
    graceRows.get('deneme-kurum').approved_ms = String(FIRST + DAY)
    setNow(FIRST + GRACE_MS)
    const billed = await handler(get())
    assert.equal(billed.status, 200)
    assert.equal((await billed.json()).chargeCents, usageCents)
  }
})

test('ID-P255 the first limit crossing survives elapsed server time during a read', async () => {
  let at = FIRST
  const grace = new OverageGrace({
    store: {markFirstOverage: async ({at}) => ({firstOverageAt: at, approvedAt: null})},
    now: () => at,
  })
  const handler = graceSummaryHandler({
    grace, now: () => at, session: {check: async () => SESSIONS['token-okuma']},
    usage: {total: async () => { at += 17; return FREE_LIMIT + 10 }},
  })
  const res = await handler(get())
  assert.equal(res.status, 200)
  assert.equal((await res.json()).firstOverageAt, FIRST + 17)
})

test('ID-P255 rejects ambiguous session status before reading usage', async () => {
  for (const active of [0, 'false', null]) {
    const {handler, sqlCalls} = trial({session: {check: async () => ({...SESSIONS['token-okuma'], active})}})
    assert.equal((await handler(get())).status, 401)
    assert.equal(sqlCalls.length, 0)
  }
})

test('ID-P255 a usage read crossing into a new month cannot start grace for stale usage', async () => {
  let at = Date.parse('2026-11-30T23:59:59.995Z')
  let writes = 0
  const grace = new OverageGrace({
    store: {markFirstOverage: async ({at}) => { writes++; return {firstOverageAt: at, approvedAt: null} }},
    now: () => at,
  })
  const handler = graceSummaryHandler({
    grace, now: () => at, session: {check: async () => SESSIONS['token-okuma']},
    usage: {total: async ({month}) => { at += 10; return month === '2026-11' ? FREE_LIMIT + 10 : 0 }},
  })
  assert.equal((await handler(get())).status, 503)
  assert.equal(writes, 0)
  const next = await handler(get())
  assert.equal(next.status, 200)
  assert.equal((await next.json()).status, 'within-limit')
  assert.equal(writes, 0)
})
