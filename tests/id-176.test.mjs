import test from 'node:test'
import assert from 'node:assert/strict'
import {MeterAudit} from '../cloud/meter-audit.mjs'

const ISSUER = 'https://id.example.test/realms/idpass'
const MONTH = '2026-11'
const FROM = Date.UTC(2026, 10, 1)
const TO = Date.UTC(2026, 11, 1)
const AFTER_MONTH = Date.UTC(2026, 11, 2)

// Stands in for the server's trusted access token check (signature, expiry, type).
// Each test token maps to the claims that the check would return.
const CLAIMS = {
  auditor: {iss: ISSUER, aud: ['billing-api'], azp: 'billing-console', sub: 'op-1', realm_access: {roles: ['billing-auditor']}},
  otherIssuer: {iss: 'https://evil.test/realms/idpass', aud: 'billing-api', azp: 'billing-console', sub: 'op-1', realm_access: {roles: ['billing-auditor']}},
  otherApp: {iss: ISSUER, aud: 'billing-api', azp: 'shop-web', sub: 'op-1', realm_access: {roles: ['billing-auditor']}},
  noRole: {iss: ISSUER, aud: 'billing-api', azp: 'billing-console', sub: 'op-2', realm_access: {roles: ['viewer']}},
  customerAdmin: {iss: ISSUER, aud: 'billing-api', azp: 'billing-console', sub: 'acme-admin', realm_access: {roles: ['billing-auditor']}},
}

const verifyAccessToken = async token => {
  if (!Object.hasOwn(CLAIMS, token)) throw new Error('imza geçersiz')
  return structuredClone(CLAIMS[token])
}

// Keycloak user attribute that names the organization of each account.
const ORGANIZATIONS = {
  'op-1': 'atonota', 'op-2': 'atonota', 'acme-admin': 'acme',
  a1: 'acme', a2: 'acme', a3: 'acme', b1: 'beta', b2: 'beta',
}

function directory(organizations = ORGANIZATIONS) {
  return {
    calls: 0,
    async organizationOf(userId) {
      this.calls++
      return organizations[userId] ?? null
    },
  }
}

function eventSource(byCustomer, {fail = []} = {}) {
  return {
    reads: [],
    async read({customer, from, to, first, max}) {
      this.reads.push({customer, from, to, first, max})
      if (fail.includes(customer)) throw new Error('bağlantı koptu: iç ayrıntı')
      return (byCustomer[customer] ?? []).slice(first, first + max)
    },
  }
}

function draftStore(rows) {
  const drafts = new Map(rows.map(row => [row.id, {...row}]))
  return {
    drafts,
    verified: [],
    held: [],
    lists: 0,
    async list({month}) {
      this.lists++
      await new Promise(resolve => setTimeout(resolve, 5))
      return [...drafts.values()].filter(row => row.month === month).map(row => ({...row}))
    },
    // Applies only when the version is still the same. A changed draft is never overwritten.
    async verify({id, version, counted}) {
      const row = drafts.get(id)
      if (!row || row.version !== version || row.status !== 'draft') return false
      row.version++
      row.checked = 'verified'
      this.verified.push({id, counted})
      return true
    },
    async hold({id, version, counted, expected}) {
      const row = drafts.get(id)
      if (!row || row.version !== version || row.status !== 'draft') return false
      row.version++
      row.checked = 'held'
      this.held.push({id, counted, expected})
      return true
    },
  }
}

function audit({events, drafts, dir = directory(), now = AFTER_MONTH} = {}) {
  return new MeterAudit({
    verifyAccessToken,
    issuer: ISSUER,
    audience: 'billing-api',
    application: 'billing-console',
    role: 'billing-auditor',
    operator: 'atonota',
    directory: dir,
    events,
    drafts,
    now: () => now,
  })
}

const byCustomer = results => Object.fromEntries(results.map(entry => [entry.customer, entry]))

test('ID-176-A: aynı ayda iki bağımsız sayım eşitse taslak doğrulanır', async () => {
  const events = eventSource({
    // a1 iki kez girdi. Benzersiz hesap sayısı 2 olur.
    acme: [
      {id: 'e1', userId: 'a1', time: FROM},
      {id: 'e2', userId: 'a1', time: FROM + 1000},
      {id: 'e3', userId: 'a2', time: TO - 1},
    ],
    beta: [{id: 'e4', userId: 'b1', time: FROM + 5}],
  })
  const drafts = draftStore([
    {id: 'inv-acme', customer: 'acme', month: MONTH, total: 2, version: 1, status: 'draft'},
    {id: 'inv-beta', customer: 'beta', month: MONTH, total: 1, version: 4, status: 'draft'},
  ])

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  assert.equal(report.month, MONTH)
  const results = byCustomer(report.results)
  assert.deepEqual(results.acme, {customer: 'acme', draft: 'inv-acme', status: 'verified', counted: 2})
  assert.deepEqual(results.beta, {customer: 'beta', draft: 'inv-beta', status: 'verified', counted: 1})
  const verified = [...drafts.verified].sort((a, b) => a.id.localeCompare(b.id))
  assert.deepEqual(verified, [{id: 'inv-acme', counted: 2}, {id: 'inv-beta', counted: 1}])
  assert.deepEqual(drafts.held, [])
  // Olaylar ay sınırıyla istenir.
  assert.ok(events.reads.every(read => read.from === FROM && read.to === TO))
})

test('ID-176-B: toplamda bir hesap farkı varsa yalnız ilgili müşteride fark görünür', async () => {
  const events = eventSource({
    acme: [{id: 'e1', userId: 'a1', time: FROM}, {id: 'e2', userId: 'a2', time: FROM + 1}],
    beta: [{id: 'e3', userId: 'b1', time: FROM}, {id: 'e4', userId: 'b2', time: FROM}],
  })
  const drafts = draftStore([
    {id: 'inv-acme', customer: 'acme', month: MONTH, total: 3, version: 1, status: 'draft'},
    {id: 'inv-beta', customer: 'beta', month: MONTH, total: 2, version: 1, status: 'draft'},
  ])

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  const results = byCustomer(report.results)
  assert.deepEqual(results.acme, {customer: 'acme', draft: 'inv-acme', status: 'mismatch', counted: 2, expected: 3})
  assert.deepEqual(results.beta, {customer: 'beta', draft: 'inv-beta', status: 'verified', counted: 2})
  assert.deepEqual(drafts.held, [{id: 'inv-acme', counted: 2, expected: 3}])
  assert.deepEqual(drafts.verified, [{id: 'inv-beta', counted: 2}])
  assert.equal(drafts.drafts.get('inv-acme').checked, 'held')
})

test('bir müşterinin okuma hatası diğer müşterinin taslağını durdurmaz', async () => {
  const events = eventSource({beta: [{id: 'e1', userId: 'b1', time: FROM}]}, {fail: ['acme']})
  const drafts = draftStore([
    {id: 'inv-acme', customer: 'acme', month: MONTH, total: 1, version: 1, status: 'draft'},
    {id: 'inv-beta', customer: 'beta', month: MONTH, total: 1, version: 1, status: 'draft'},
  ])

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  const results = byCustomer(report.results)
  // Sağlayıcının iç hata metni rapora geçmez.
  assert.deepEqual(results.acme, {customer: 'acme', draft: 'inv-acme', status: 'error', error: 'Doğrulanamadı'})
  assert.equal(results.beta.status, 'verified')
  assert.equal(drafts.drafts.get('inv-acme').checked, undefined)
  assert.deepEqual(drafts.verified, [{id: 'inv-beta', counted: 1}])
})

test('başka kurumun hesabı bu müşterinin sayımına girmez', async () => {
  // Sunucu süzgeci yanlış olsa da b1 hesabı beta kurumundadır.
  const events = eventSource({acme: [{id: 'e1', userId: 'a1', time: FROM}, {id: 'e2', userId: 'b1', time: FROM}]})
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 2, version: 1, status: 'draft'}])

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  assert.deepEqual(report.results, [{customer: 'acme', draft: 'inv-acme', status: 'mismatch', counted: 1, expected: 2}])
  assert.deepEqual(drafts.verified, [])
})

test('başka kurumun yöneticisi ve yetkisiz oturumlar denetimi çalıştıramaz', async () => {
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 0, version: 1, status: 'draft'}])
  const service = audit({events: eventSource({}), drafts})

  await assert.rejects(service.audit({token: 'sahte', month: MONTH}), {message: 'Oturum doğrulanamadı'})
  await assert.rejects(service.audit({token: '', month: MONTH}), {message: 'Oturum doğrulanamadı'})
  await assert.rejects(service.audit({token: 'otherIssuer', month: MONTH}), {message: 'Oturum doğrulanamadı'})
  await assert.rejects(service.audit({token: 'otherApp', month: MONTH}), {message: 'Bu işlem için yetkiniz yok'})
  await assert.rejects(service.audit({token: 'noRole', month: MONTH}), {message: 'Bu işlem için yetkiniz yok'})
  // acme yöneticisi doğru role sahip olsa da işletmeci kurumunda değildir.
  await assert.rejects(service.audit({token: 'customerAdmin', month: MONTH}), {message: 'Bu işlem için yetkiniz yok'})
  assert.equal(drafts.lists, 0)
  assert.equal(drafts.drafts.get('inv-acme').checked, undefined)
})

test('aynı ay için eşzamanlı iki istek taslağı bir kez işler', async () => {
  const events = eventSource({acme: [{id: 'e1', userId: 'a1', time: FROM}]})
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 1, version: 1, status: 'draft'}])
  const service = audit({events, drafts})

  const [first, second] = await Promise.all([
    service.audit({token: 'auditor', month: MONTH}),
    service.audit({token: 'auditor', month: MONTH}),
  ])

  assert.deepEqual(first, second)
  assert.equal(drafts.lists, 1)
  assert.deepEqual(drafts.verified, [{id: 'inv-acme', counted: 1}])

  // Bir sonraki istek yeni bir çalışma başlatır. Doğrulanmış taslak yeniden yazılmaz.
  drafts.drafts.get('inv-acme').status = 'final'
  const later = await service.audit({token: 'auditor', month: MONTH})
  assert.equal(drafts.lists, 2)
  assert.deepEqual(later.results, [])
})

test('taslak okumadan sonra değişirse üzerine yazılmaz', async () => {
  const events = eventSource({acme: [{id: 'e1', userId: 'a1', time: FROM}]})
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 1, version: 1, status: 'draft'}])
  const list = drafts.list.bind(drafts)
  drafts.list = async input => {
    const rows = await list(input)
    drafts.drafts.get('inv-acme').version++
    return rows
  }

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  assert.deepEqual(report.results, [{customer: 'acme', draft: 'inv-acme', status: 'error', error: 'Taslak değişti'}])
  assert.deepEqual(drafts.verified, [])
})

test('ay sınırındaki olaylar doğru sayılır', async () => {
  const events = eventSource({
    acme: [
      {id: 'e0', userId: 'a3', time: FROM - 1},
      {id: 'e1', userId: 'a1', time: FROM},
      {id: 'e2', userId: 'a2', time: TO - 1},
      {id: 'e3', userId: 'a3', time: TO},
    ],
  })
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 2, version: 1, status: 'draft'}])

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  assert.deepEqual(report.results, [{customer: 'acme', draft: 'inv-acme', status: 'verified', counted: 2}])
})

test('bitmemiş ay ve geçersiz ay reddedilir, tam bitiş anı kabul edilir', async () => {
  const rows = [{id: 'inv-acme', customer: 'acme', month: MONTH, total: 0, version: 1, status: 'draft'}]

  const early = draftStore(rows)
  await assert.rejects(audit({events: eventSource({}), drafts: early, now: TO - 1}).audit({token: 'auditor', month: MONTH}),
    {message: 'Ay henüz bitmedi'})
  assert.equal(early.lists, 0)

  for (const month of ['2026-13', '2026-1', '1999-12', '2026-00', undefined]) {
    await assert.rejects(audit({events: eventSource({}), drafts: draftStore(rows)}).audit({token: 'auditor', month}),
      {message: 'Geçersiz ay'})
  }

  const exact = draftStore(rows)
  const report = await audit({events: eventSource({}), drafts: exact, now: TO}).audit({token: 'auditor', month: MONTH})
  assert.deepEqual(report.results, [{customer: 'acme', draft: 'inv-acme', status: 'verified', counted: 0}])
})

test('olaylar sayfa sayfa okunur ve tekrar eden olay bir kez sayılır', async () => {
  const organizations = {...ORGANIZATIONS}
  const many = []
  for (let index = 0; index < 150; index++) {
    organizations['u' + index] = 'acme'
    many.push({id: 'e' + index, userId: 'u' + index, time: FROM + index})
  }
  many.push({id: 'e0', userId: 'u0', time: FROM})
  const events = eventSource({acme: many})
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 150, version: 1, status: 'draft'}])

  const report = await audit({events, drafts, dir: directory(organizations)}).audit({token: 'auditor', month: MONTH})

  assert.deepEqual(report.results, [{customer: 'acme', draft: 'inv-acme', status: 'verified', counted: 150}])
  assert.deepEqual(events.reads.map(read => read.first), [0, 100, 151])
})

test('kesinleşmiş fatura değiştirilmez, aynı müşterinin iki taslağı doğrulanmaz', async () => {
  const events = eventSource({acme: [{id: 'e1', userId: 'a1', time: FROM}], beta: [{id: 'e2', userId: 'b1', time: FROM}]})
  const drafts = draftStore([
    {id: 'inv-old', customer: 'beta', month: MONTH, total: 9, version: 1, status: 'final'},
    {id: 'inv-beta', customer: 'beta', month: MONTH, total: 1, version: 1, status: 'draft'},
    {id: 'inv-acme-1', customer: 'acme', month: MONTH, total: 1, version: 1, status: 'draft'},
    {id: 'inv-acme-2', customer: 'acme', month: MONTH, total: 1, version: 1, status: 'draft'},
  ])

  const report = await audit({events, drafts}).audit({token: 'auditor', month: MONTH})

  assert.deepEqual(report.results, [
    {customer: 'acme', draft: 'inv-acme-1', status: 'error', error: 'Aynı müşteri için birden çok taslak'},
    {customer: 'acme', draft: 'inv-acme-2', status: 'error', error: 'Aynı müşteri için birden çok taslak'},
    {customer: 'beta', draft: 'inv-beta', status: 'verified', counted: 1},
  ])
  assert.equal(drafts.drafts.get('inv-old').checked, undefined)
  assert.equal(drafts.drafts.get('inv-old').version, 1)
  assert.deepEqual(drafts.verified, [{id: 'inv-beta', counted: 1}])
})

test('eksik bağlantıyla hizmet kurulmaz', () => {
  assert.throws(() => new MeterAudit({}), TypeError)
  assert.throws(() => audit({events: {}, drafts: draftStore([])}), TypeError)
})

for (const [reason, rows, total] of [
  ['zamanı eksik olay', [{id: 'e1', userId: 'a1'}], 0],
  ['metin biçimindeki zaman', [{id: 'e1', userId: 'a1', time: String(FROM)}], 0],
  ['geçersiz tarih', [{id: 'e1', userId: 'a1', time: Number.MAX_SAFE_INTEGER}], 0],
  ['kurumu bilinmeyen hesap', [{id: 'e1', userId: 'unknown', time: FROM}], 0],
  ['geçersiz kurum adı', [{id: 'e1', userId: 'invalid', time: FROM}], 0],
  ['aynı olay için iki hesap', [
    {id: 'e1', userId: 'a1', time: FROM}, {id: 'e1', userId: 'a2', time: FROM},
  ], 1],
  ['aynı olay için iki zaman', [
    {id: 'e1', userId: 'a1', time: FROM}, {id: 'e1', userId: 'a1', time: FROM + 1},
  ], 1],
  ['iki sayfada aynı olay için farklı aylar', [
    ...Array.from({length: 100}, (_, i) => ({id: 'e' + i, userId: 'a1', time: FROM - 1})),
    {id: 'e0', userId: 'a1', time: FROM},
  ], 0],
]) {
  test(`ID-176: ${reason} varsa taslak değişmez`, async () => {
    const events = eventSource({acme: rows, beta: [{id: 'b', userId: 'b1', time: FROM}]})
    const drafts = draftStore([
      {id: 'inv-acme', customer: 'acme', month: MONTH, total, version: 1, status: 'draft'},
      {id: 'inv-beta', customer: 'beta', month: MONTH, total: 1, version: 1, status: 'draft'},
    ])
    const dir = directory({...ORGANIZATIONS, invalid: ' '})
    const {results} = await audit({events, drafts, dir}).audit({token: 'auditor', month: MONTH})
    assert.deepEqual(byCustomer(results).acme,
      {customer: 'acme', draft: 'inv-acme', status: 'error', error: 'Doğrulanamadı'})
    assert.equal(drafts.drafts.get('inv-acme').version, 1)
    assert.deepEqual(drafts.verified, [{id: 'inv-beta', counted: 1}])
    assert.deepEqual(drafts.held, [])
  })
}

test('ID-176: başka ay ve başka kurum dışarıda kalınca sıfır toplam doğrulanır', async () => {
  const events = eventSource({acme: [
    {id: 'outside', userId: 'unknown', time: TO},
    {id: 'other', userId: 'b1', time: FROM},
  ]})
  const drafts = draftStore([{id: 'inv-acme', customer: 'acme', month: MONTH, total: 0, version: 1, status: 'draft'}])
  await audit({events, drafts}).audit({token: 'auditor', month: MONTH})
  assert.deepEqual(drafts.verified, [{id: 'inv-acme', counted: 0}])
})
