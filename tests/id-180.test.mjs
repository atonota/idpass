import test from 'node:test'
import assert from 'node:assert/strict'
import {MemoryOrganizationEvents, MemoryRetentionHolds} from '../retention.mjs'
import {RecordRetentionLimit} from '../cloud/retention-policy.mjs'

const DAY = 24 * 60 * 60 * 1000
const now = Date.UTC(2026, 11, 24, 12, 0)
const ago = days => now - days * DAY
const ISSUER = 'https://kimlik.example/realms/idpass'
const AUDIENCE = 'idpass-retention'

// Tokens are checked by the server. The test stands in for the Keycloak signature check.
function claims(organization, roles = ['retention-admin']) {
  return {
    iss: ISSUER, aud: AUDIENCE, sub: 'yonetici-' + organization,
    organization: [organization],
    resource_access: {[AUDIENCE]: {roles}},
  }
}

const tokens = {
  multi: {...claims('kurum-a'), organization: ['kurum-a', 'kurum-b']},
  wrong: {...claims('kurum-a'), sub: 'yonetici-kurum-b'},
  nobody: {...claims('kurum-a'), sub: ''},
  'kurum-a': claims('kurum-a'),
  'kurum-b': claims('kurum-b'),
  'rolsuz-a': claims('kurum-a', []),
  'baska-kaynak': {...claims('kurum-a'), iss: 'https://sahte.example/realms/idpass'},
  'harita-a': {...claims('kurum-a'), organization: {'kurum-a': {id: 'org-1'}}},
}

// Each example builds its own trial store. Nothing is shared between examples.
function trial({clock = () => now, approved = {'kurum-a': 400, 'kurum-b': 400}, legal = {'kurum-a': 90, 'kurum-b': 90}} = {}) {
  const events = new MemoryOrganizationEvents()
  const holds = new MemoryRetentionHolds()
  const service = new RecordRetentionLimit({
    authorizeRetention: async ({subject, organization}) => subject === 'yonetici-' + organization,
    verifyAccessToken: async token => {
      if (!Object.hasOwn(tokens, token)) throw new Error('imza geçersiz')
      return tokens[token]
    },
    issuer: ISSUER,
    audience: AUDIENCE,
    approved: {days: async organization => approved[organization] ?? null},
    legal: {maxDays: async organization => legal[organization] ?? null},
    events,
    holds,
    now: clock,
  })
  const ids = () => events.list().map(event => event.organization + '/' + event.id).sort()
  return {events, holds, service, ids}
}

test('ID-180-A süresi dolmuş deneme kaydı: yalnız süresi dolan kayıt silinir', async () => {
  const {events, service, ids} = trial()
  // The organization approved 400 days. The legal decision allows only 90 days.
  events.record({id: 'eski', organization: 'kurum-a', type: 'LOGIN', time: ago(100)})
  events.record({id: 'sinirin-hemen-oncesi', organization: 'kurum-a', type: 'LOGIN', time: ago(90) - 1})
  events.record({id: 'tam-sinirda', organization: 'kurum-a', type: 'LOGIN', time: ago(90)})
  events.record({id: 'yeni', organization: 'kurum-a', type: 'LOGIN', time: ago(30)})
  // Another organization's expired record is not touched by this run.
  events.record({id: 'eski', organization: 'kurum-b', type: 'LOGIN', time: ago(100)})

  const report = await service.apply({token: 'kurum-a', organization: 'kurum-a'})

  assert.deepEqual(report, {
    organization: 'kurum-a', days: 90, cutoff: new Date(ago(90)).toISOString(),
    removed: ['eski', 'sinirin-hemen-oncesi'], held: [],
  })
  assert.deepEqual(ids(), ['kurum-a/tam-sinirda', 'kurum-a/yeni', 'kurum-b/eski'])

  // A second run finds nothing more to remove.
  assert.deepEqual((await service.apply({token: 'kurum-a', organization: 'kurum-a'})).removed, [])

  // The Keycloak organization claim may also be a map of organizations.
  assert.deepEqual((await service.apply({token: 'harita-a', organization: 'kurum-a'})).removed, [])
})

test('ID-180-A kurum süresi yasal sınırdan kısaysa kurum süresi kullanılır', async () => {
  const {events, service, ids} = trial({approved: {'kurum-a': 20}, legal: {'kurum-a': 90}})
  events.record({id: 'yirmi-bir-gun', organization: 'kurum-a', time: ago(21)})
  events.record({id: 'on-gun', organization: 'kurum-a', time: ago(10)})

  const report = await service.apply({token: 'kurum-a', organization: 'kurum-a'})

  assert.equal(report.days, 20)
  assert.deepEqual(report.removed, ['yirmi-bir-gun'])
  assert.deepEqual(ids(), ['kurum-a/on-gun'])
})

test('ID-180-B korunan ve süresi dolan kayıt: kayıt korunur', async () => {
  const {events, holds, service, ids} = trial()
  events.record({id: 'korunan', organization: 'kurum-a', type: 'LOGIN', time: ago(200)})
  events.record({id: 'aralikta', organization: 'kurum-a', type: 'LOGIN', time: ago(150)})
  events.record({id: 'korumasiz', organization: 'kurum-a', type: 'LOGIN', time: ago(200)})
  holds.add({organization: 'kurum-a', events: ['korunan']})
  holds.add({organization: 'kurum-a', from: ago(160), until: ago(140)})
  // A hold of another organization does not protect this organization's record.
  holds.add({organization: 'kurum-b', events: ['korumasiz']})

  const report = await service.apply({token: 'kurum-a', organization: 'kurum-a'})

  assert.deepEqual(report.removed, ['korumasiz'])
  assert.deepEqual(report.held.sort(), ['aralikta', 'korunan'])
  assert.deepEqual(ids(), ['kurum-a/aralikta', 'kurum-a/korunan'])
})

test('ID-180-B koruma kararları okunamazsa hiçbir kayıt silinmez', async () => {
  const events = new MemoryOrganizationEvents()
  events.record({id: 'belirsiz', organization: 'kurum-a', time: ago(200)})
  const service = new RecordRetentionLimit({
    authorizeRetention: async ({subject, organization}) => subject === 'yonetici-' + organization,
    verifyAccessToken: async () => tokens['kurum-a'],
    issuer: ISSUER, audience: AUDIENCE,
    approved: {days: async () => 400},
    legal: {maxDays: async () => 90},
    events,
    holds: {active: async () => { throw new Error('koruma kaydı okunamadı') }},
    now: () => now,
  })

  await assert.rejects(service.apply({token: 'kurum-a', organization: 'kurum-a'}))
  assert.equal(events.list().length, 1)
})

test('başka kurumun kayıtlarına ve yetkisiz isteğe izin verilmez', async () => {
  const {events, service} = trial()
  events.record({id: 'eski', organization: 'kurum-a', time: ago(200)})

  const denied = [
    {token: 'kurum-b', organization: 'kurum-a'},
    {token: 'rolsuz-a', organization: 'kurum-a'},
    {token: 'baska-kaynak', organization: 'kurum-a'},
    {token: 'imzasiz', organization: 'kurum-a'},
    {token: '', organization: 'kurum-a'},
    {token: 'kurum-a', organization: ''},
    {token: 'kurum-a', organization: 'kurum/a'},
    {token: 'kurum-a'},
  ]
  for (const request of denied) {
    await assert.rejects(service.apply(request))
  }
  assert.equal(events.list().length, 1)
})

test('yanlış veya okunamayan süre hiçbir kaydı silmez', async () => {
  const cases = [
    {approved: {'kurum-a': 0}},
    {approved: {'kurum-a': 1.5}},
    {approved: {'kurum-a': '30'}},
    {approved: {'kurum-a': 3651}},
    {legal: {'kurum-a': 0}},
    {legal: {'kurum-a': -5}},
    {legal: {'kurum-a': 3651}},
  ]
  for (const rules of cases) {
    const {events, service} = trial(rules)
    events.record({id: 'eski', organization: 'kurum-a', time: ago(200)})
    await assert.rejects(service.apply({token: 'kurum-a', organization: 'kurum-a'}), TypeError)
    assert.equal(events.list().length, 1)
  }

  // A store that cannot answer stops the run.
  const events = new MemoryOrganizationEvents()
  events.record({id: 'eski', organization: 'kurum-a', time: ago(200)})
  const broken = new RecordRetentionLimit({
    authorizeRetention: async ({subject, organization}) => subject === 'yonetici-' + organization,
    verifyAccessToken: async () => tokens['kurum-a'],
    issuer: ISSUER, audience: AUDIENCE,
    approved: {days: async () => 400},
    legal: {maxDays: async () => { throw new Error('yasal karar deposu kapalı') }},
    events, holds: new MemoryRetentionHolds(), now: () => now,
  })
  await assert.rejects(broken.apply({token: 'kurum-a', organization: 'kurum-a'}), /Saklama kuralı okunamadı/)
  assert.equal(events.list().length, 1)
})

test('sınır değerleri: 1 gün ve 3650 gün kabul edilir', async () => {
  const short = trial({approved: {'kurum-a': 1}, legal: {'kurum-a': 3650}})
  short.events.record({id: 'iki-gun', organization: 'kurum-a', time: ago(2)})
  short.events.record({id: 'yarim-gun', organization: 'kurum-a', time: now - DAY / 2})
  const shortReport = await short.service.apply({token: 'kurum-a', organization: 'kurum-a'})
  assert.equal(shortReport.days, 1)
  assert.deepEqual(shortReport.removed, ['iki-gun'])

  const long = trial({approved: {'kurum-a': 3650}, legal: {'kurum-a': null}})
  long.events.record({id: 'cok-eski', organization: 'kurum-a', time: ago(3651)})
  long.events.record({id: 'eski', organization: 'kurum-a', time: ago(3649)})
  const longReport = await long.service.apply({token: 'kurum-a', organization: 'kurum-a'})
  assert.equal(longReport.days, 3650)
  assert.deepEqual(longReport.removed, ['cok-eski'])
})

test('onaylı süre yoksa kayıt silinmez', async () => {
  const {events, service} = trial({approved: {}})
  events.record({id: 'eski', organization: 'kurum-a', time: ago(5000)})
  const report = await service.apply({token: 'kurum-a', organization: 'kurum-a'})
  assert.deepEqual(report, {organization: 'kurum-a', days: null, cutoff: null, removed: [], held: []})
  assert.equal(events.list().length, 1)
})

test('aynı anda gelen iki istek kaydı bir kez siler ve yeni korumaya uyar', async () => {
  const {events, holds, service, ids} = trial()
  events.record({id: 'eski', organization: 'kurum-a', time: ago(200)})
  events.record({id: 'sonradan-korunan', organization: 'kurum-a', time: ago(200)})

  const first = service.apply({token: 'kurum-a', organization: 'kurum-a'})
  const second = service.apply({token: 'kurum-a', organization: 'kurum-a'})
  // A hold that arrives while the requests are running still protects the record.
  holds.add({organization: 'kurum-a', events: ['sonradan-korunan']})
  const reports = await Promise.all([first, second])

  assert.deepEqual(reports.flatMap(report => report.removed), ['eski'])
  assert.deepEqual(reports.map(report => report.held), [['sonradan-korunan'], ['sonradan-korunan']])
  assert.deepEqual(ids(), ['kurum-a/sonradan-korunan'])
})

test('eksik bağımlılıkla hizmet kurulmaz', () => {
  const base = {
    authorizeRetention: async ({subject, organization}) => subject === 'yonetici-' + organization,
    verifyAccessToken: async () => ({}), issuer: ISSUER, audience: AUDIENCE,
    approved: {days: async () => 1}, legal: {maxDays: async () => 1},
    events: new MemoryOrganizationEvents(), holds: new MemoryRetentionHolds(),
  }
  for (const missing of ['authorizeRetention', 'verifyAccessToken', 'issuer', 'audience', 'approved', 'legal', 'events', 'holds']) {
    assert.throws(() => new RecordRetentionLimit({...base, [missing]: undefined}), TypeError)
  }
})

test('ID-180 yetki tek bir kuruma ve kullanıcıya ait olmalı', async () => {
  const {events, service, ids} = trial()
  events.record({id: 'eski', organization: 'kurum-a', type: 'LOGIN', time: ago(100)})
  for (const token of ['multi', 'wrong', 'nobody']) {
    await assert.rejects(service.apply({token, organization: 'kurum-a'}))
    assert.deepEqual(ids(), ['kurum-a/eski'])
  }
})

test('IP-E08 İki kurumun aynı gün açılan kayıtları kendi sürelerinde silinir', async () => {
  let time = now
  const {events, service, ids} = trial({clock: () => time, approved: {'kurum-a': 7, 'kurum-b': 30}})
  const apply = organization => service.apply({token: organization, organization})
  for (const organization of ['kurum-a', 'kurum-b']) {
    events.record({id: 'giris', organization, type: 'LOGIN', time})
  }
  time += 7 * DAY
  assert.deepEqual((await apply('kurum-a')).removed, [])
  time++
  assert.deepEqual((await apply('kurum-a')).removed, ['giris'])
  assert.deepEqual((await apply('kurum-b')).removed, [])
  assert.deepEqual(ids(), ['kurum-b/giris'])
  time += 23 * DAY
  assert.deepEqual((await apply('kurum-b')).removed, ['giris'])
  assert.deepEqual(ids(), [])
})
