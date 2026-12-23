import test from 'node:test'
import assert from 'node:assert/strict'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {EnterpriseRegistry} from '@atonota/idpass/enterprise'
import {HttpOrganizationSink, OrganizationEventExport} from '@atonota/idpass/event-export'

const realm = 'idpass-local'
const day = Date.UTC(2026, 11, 23, 9, 0)
const window = {from: day, to: day + 60 * 60000}

// Synthetic values only. Each one is easy to find if it leaks into a summary.
const SECRETS = ['Parola-ZZ-111', '482913', 'oturum-anahtari-ZZ', 'kod-ZZ-', '198.51.100.', 'sess-ZZ-', 'service-token', 'kurum-anahtari-']

// Each example builds its own trial area: its own Keycloak stand-in, its own organization systems.
function trial(prefix, {users, events, pageSize = 100}) {
  const requests = []
  const byId = new Map(users.map(user => [user.id, user]))
  // Stands in for the Keycloak 26 admin API: one user and the realm events, newest first.
  const keycloakFetch = async (input, init = {}) => {
    const url = new URL(input)
    requests.push({pathname: url.pathname, search: url.search})
    if (init.headers?.authorization !== 'Bearer service-token') return new Response(null, {status: 403})
    const rest = url.pathname.slice(`/admin/realms/${realm}`.length)
    const one = /^\/users\/([^/]+)$/.exec(rest)
    if (one) {
      const user = byId.get(decodeURIComponent(one[1]))
      return user ? Response.json({...user, credentials: [{value: 'Parola-ZZ-111'}]}) : new Response(null, {status: 404})
    }
    if (rest === '/events') {
      const types = url.searchParams.getAll('type')
      const first = Number(url.searchParams.get('first'))
      const max = Math.min(Number(url.searchParams.get('max')), pageSize)
      const list = events.filter(event => types.includes(event.type)).sort((a, b) => b.time - a.time)
      return Response.json(list.slice(first, first + max))
    }
    return new Response(null, {status: 404})
  }
  const keycloak = new KeycloakAdmin({url: 'http://localhost:8080', realm, token: async () => 'service-token', fetch: keycloakFetch})

  // Stands in for each organization's own system. Every request is kept by address.
  const received = new Map()
  const failing = new Set()
  const sinkFetch = async (input, init) => {
    const list = received.get(String(input)) ?? []
    list.push({authorization: init.headers.authorization, body: init.body, redirect: init.redirect})
    received.set(String(input), list)
    return new Response(null, {status: failing.has(String(input)) ? 503 : 202})
  }
  const sink = new HttpOrganizationSink({fetch: sinkFetch})
  const endpoint = organization => `https://${prefix}.${organization}.ornek.test/olaylar`
  return {keycloak, sink, received, failing, requests, endpoint}
}

const member = (id, tenant) => ({id, username: id + '@ornek.test', attributes: tenant ? {idp_tenant: [tenant]} : {}})

function event(id, type, userId, minutes, clientId, extra = {}) {
  return {
    id, type, realmId: realm, clientId, userId, time: day + minutes * 60000,
    ipAddress: '198.51.100.' + minutes, sessionId: 'sess-ZZ-' + id,
    ...extra,
    details: {
      ...extra.details,
      auth_method: 'openid-connect', code_id: 'kod-ZZ-' + id, username: userId + '@ornek.test',
      password: 'Parola-ZZ-111', otp: '482913', session_key: 'oturum-anahtari-ZZ',
    },
  }
}

const bodies = (received, address) => (received.get(address) ?? []).map(request => JSON.parse(request.body))

test('ID-133-A iki kurumdan giriş olayları: her kurum yalnız kendi özetini alır', async () => {
  const area = trial('id-133-a', {
    pageSize: 2,
    users: [member('calisan-a1', 'kurum-a'), member('calisan-a2', 'kurum-a'), member('calisan-b1', 'kurum-b')],
    events: [
      event('a-giris-1', 'LOGIN', 'calisan-a1', 5, 'idpass-portal', {details: {idp_tenant: 'kurum-a'}}),
      event('a-hata-1', 'LOGIN_ERROR', 'calisan-a2', 10, 'idpass-portal', {details: {idp_tenant: 'kurum-a'}, error: 'invalid_user_credentials'}),
      event('b-giris-1', 'LOGIN', 'calisan-b1', 15, 'kurum-b-uygulama', {details: {idp_tenant: 'kurum-b'}}),
      event('b-hata-1', 'LOGIN_ERROR', 'calisan-b1', 20, 'kurum-b-uygulama', {details: {idp_tenant: 'kurum-b'}, error: 'invalid_user_credentials'}),
      event('a-yenile', 'REFRESH_TOKEN', 'calisan-a1', 25, 'idpass-portal', {details: {idp_tenant: 'kurum-a'}}),
      event('a-eposta', 'UPDATE_EMAIL', 'calisan-a1', 30, 'idpass-portal', {details: {idp_tenant: 'kurum-a'}}),
      // Outside the time range: belongs to the next run.
      event('a-sonra', 'LOGIN', 'calisan-a1', 61, 'idpass-portal', {details: {idp_tenant: 'kurum-a'}}),
    ],
  })
  const exporter = new OrganizationEventExport({
    keycloak: area.keycloak,
    sink: area.sink,
    subscriptions: {
      'kurum-a': {types: ['LOGIN', 'LOGIN_ERROR', 'UPDATE_EMAIL'], endpoint: area.endpoint('kurum-a'), token: async () => 'kurum-anahtari-a'},
      // Kurum B subscribed only to successful sign-ins.
      'kurum-b': {types: ['LOGIN'], endpoint: area.endpoint('kurum-b')},
    },
  })

  const report = await exporter.run(window)
  assert.deepEqual(report, [
    {organization: 'kurum-a', sent: true, events: 3},
    {organization: 'kurum-b', sent: true, events: 1},
  ])

  const [a] = bodies(area.received, area.endpoint('kurum-a'))
  assert.deepEqual(a, {
    organization: 'kurum-a', from: '2026-12-23T09:00:00.000Z', to: '2026-12-23T10:00:00.000Z',
    counts: {LOGIN: 1, LOGIN_ERROR: 1, UPDATE_EMAIL: 1},
    events: [
      {id: 'a-giris-1', type: 'LOGIN', time: '2026-12-23T09:05:00.000Z', application: 'idpass-portal', result: 'success'},
      {id: 'a-hata-1', type: 'LOGIN_ERROR', time: '2026-12-23T09:10:00.000Z', application: 'idpass-portal', result: 'failure'},
      {id: 'a-eposta', type: 'UPDATE_EMAIL', time: '2026-12-23T09:30:00.000Z', application: 'idpass-portal', result: 'success'},
    ],
  })
  const [b] = bodies(area.received, area.endpoint('kurum-b'))
  assert.deepEqual(b.counts, {LOGIN: 1})
  assert.deepEqual(b.events.map(row => row.id), ['b-giris-1'])

  // Each organization gets exactly one request with its own token, and redirects are refused.
  const [requestA] = area.received.get(area.endpoint('kurum-a'))
  const [requestB] = area.received.get(area.endpoint('kurum-b'))
  assert.equal(requestA.authorization, 'Bearer kurum-anahtari-a')
  assert.equal(requestB.authorization, undefined)
  assert.equal(requestA.redirect, 'error')
  assert.equal(area.received.size, 2)

  // Secret fields are removed before sending.
  for (const request of [requestA, requestB]) {
    for (const secret of SECRETS) assert.ok(!request.body.includes(secret), secret)
    for (const key of ['password', 'otp', 'session', 'code', 'ipAddress', 'details', 'username', 'userId', 'calisan-']) {
      assert.ok(!request.body.includes(key), key)
    }
  }
  assert.ok(!requestA.body.includes('kurum-b'))
  assert.ok(!requestB.body.includes('kurum-a'))

  // Keycloak is asked only for the subscribed types, inside the range.
  const query = new URLSearchParams(area.requests.find(request => request.pathname.endsWith('/events')).search)
  assert.deepEqual(query.getAll('type'), ['LOGIN', 'LOGIN_ERROR', 'UPDATE_EMAIL'])
  assert.equal(query.get('dateFrom'), '2026-12-23')
})

test('ID-133-B başka kuruma ait bildirim: yanlış hedefe veri gönderilmez', async () => {
  const area = trial('id-133-b', {
    users: [member('calisan-a1', 'kurum-a'), member('calisan-b1', 'kurum-b'), member('calisan-c1', 'kurum-c'), member('kurumsuz')],
    events: [
      // The event names kurum-a, but the member belongs to kurum-b. Neither organization receives it.
      event('sahte-a', 'LOGIN', 'calisan-b1', 5, 'idpass-portal', {details: {idp_tenant: 'kurum-a', password: 'Parola-ZZ-111'}}),
      // The event came through kurum-a's fixed enterprise provider, but the member says kurum-b.
      event('saglayici-a', 'LOGIN', 'calisan-b1', 6, 'idpass-portal', {details: {identity_provider: 'kurum-a-saml'}}),
      // kurum-c has no subscription. Its event goes nowhere.
      event('c-giris', 'LOGIN', 'calisan-c1', 10, 'kurum-c-uygulama', {details: {idp_tenant: 'kurum-c'}}),
      // A member without an organization and an unknown user go nowhere.
      event('kurumsuz', 'LOGIN', 'kurumsuz', 12, 'idpass-portal'),
      event('bilinmeyen', 'LOGIN_ERROR', 'yok', 13, 'idpass-portal', {error: 'user_not_found'}),
      // A real event of kurum-b still goes to kurum-b only.
      event('b-giris', 'LOGIN', 'calisan-b1', 20, 'kurum-b-uygulama', {details: {idp_tenant: 'kurum-b'}}),
    ],
  })
  const exporter = new OrganizationEventExport({
    keycloak: area.keycloak,
    sink: area.sink,
    enterprises: new EnterpriseRegistry({'kurum-a': 'kurum-a-saml'}),
    subscriptions: {
      'kurum-a': {types: ['LOGIN', 'LOGIN_ERROR'], endpoint: area.endpoint('kurum-a')},
      'kurum-b': {types: ['LOGIN'], endpoint: area.endpoint('kurum-b')},
    },
  })
  area.failing.add(area.endpoint('kurum-b'))

  const report = await exporter.run(window)
  assert.deepEqual(report, [
    {organization: 'kurum-a', sent: true, events: 0},
    {organization: 'kurum-b', sent: false, events: 1, error: 'Gönderilemedi'},
  ])
  // Only the two subscribed addresses were called. No other address received anything.
  assert.deepEqual([...area.received.keys()].sort(), [area.endpoint('kurum-a'), area.endpoint('kurum-b')])
  const [a] = bodies(area.received, area.endpoint('kurum-a'))
  assert.deepEqual(a.events, [])
  assert.deepEqual(a.counts, {LOGIN: 0, LOGIN_ERROR: 0})
  // kurum-b's failed summary was not moved to kurum-a or sent twice.
  const [b, ...more] = bodies(area.received, area.endpoint('kurum-b'))
  assert.deepEqual(more, [])
  assert.deepEqual(b.events.map(row => row.id), ['b-giris'])
  const all = [...area.received.values()].flat().map(request => request.body).join('\n')
  for (const name of ['sahte-a', 'saglayici-a', 'c-giris', 'kurum-c', 'kurumsuz', 'bilinmeyen']) assert.ok(!all.includes(name), name)
  for (const secret of SECRETS) assert.ok(!all.includes(secret), secret)

  // One address may not serve two organizations, and an unsafe address is refused before any read.
  const shared = {types: ['LOGIN'], endpoint: area.endpoint('ortak')}
  assert.throws(() => new OrganizationEventExport({keycloak: area.keycloak, sink: area.sink, subscriptions: {'kurum-a': shared, 'kurum-b': shared}}), TypeError)
  for (const endpoint of ['http://kurum.ornek.test/olaylar', 'https://ad:parola@kurum.ornek.test/', 'olaylar']) {
    assert.throws(() => new OrganizationEventExport({keycloak: area.keycloak, sink: area.sink, subscriptions: {'kurum-a': {types: ['LOGIN'], endpoint}}}), TypeError)
  }
  await assert.rejects(exporter.run({from: window.to, to: window.from}), TypeError)
})

test('ID-133 kurum değişince eski veya kurumu belirsiz olaylar yeni kuruma gitmez', async () => {
  const area = trial('id-133-transfer', {
    users: [member('uye', 'yeni')],
    events: [
      event('eski', 'LOGIN', 'uye', 1, 'ortak', {details: {idp_tenant: 'eski'}}),
      event('belirsiz', 'LOGIN', 'uye', 2, 'ortak'),
      event('tanimsiz', 'LOGIN', 'uye', 3, 'ortak', {details: {identity_provider: 'belirsiz'}}),
      event('uyusmaz', 'LOGIN', 'uye', 4, 'ortak', {details: {identity_provider: 'eski-saml', idp_tenant: 'yeni'}}),
      event('dogrulandi', 'LOGIN', 'uye', 5, 'ortak', {details: {identity_provider: 'yeni-saml'}}),
    ],
  })
  const exporter = new OrganizationEventExport({
    keycloak: area.keycloak, sink: area.sink,
    enterprises: new EnterpriseRegistry({eski: 'eski-saml', yeni: 'yeni-saml'}),
    subscriptions: {yeni: {types: ['LOGIN'], endpoint: area.endpoint('yeni')}},
  })
  await exporter.run(window)
  const [summary] = bodies(area.received, area.endpoint('yeni'))
  assert.deepEqual(summary.events.map(row => row.id), ['dogrulandi'])
})
