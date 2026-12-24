import test from 'node:test'
import assert from 'node:assert/strict'
import {createSecurityReport, KeycloakTokenIntrospection, OrganizationSecurityReport} from '../cloud/report.mjs'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const now = Date.UTC(2026, 11, 24, 12, 0)
// Istanbul midnight of 23 and 24 December 2026.
const DAY_START = '2026-12-22T21:00:00.000Z'
const DAY_END = '2026-12-23T21:00:00.000Z'
const at = text => Date.parse(text)

// Synthetic values only. Each one is easy to find if it leaks into an answer.
const CLIENT = {id: 'idpass-rapor', secret: 'yapay-istemci-sirri-ZZ'}
const SECRETS = ['yapay-istemci-sirri-ZZ', 'service-token', 'at-', '198.51.100.', 'sess-ZZ-', 'Parola-ZZ-111', '@ornek.test']

// Stands in for Keycloak 26: token introspection, users, realm role mappings and the admin events API.
class LocalKeycloak {
  requests = []
  #tokens = new Map()

  constructor({users, events, pageSize = 100, delays = {}, failUsers = false}) {
    this.users = new Map(users.map(user => [user.id, user]))
    this.events = events
    this.pageSize = pageSize
    this.delays = delays
    this.failUsers = failUsers
  }

  signIn(subject, {aud = CLIENT.id, azp = 'idpass-yonetim', exp = now / 1000 + 300, active = true} = {}) {
    const token = 'at-' + subject + '-' + this.#tokens.size
    this.#tokens.set(token, {sub: subject, aud, azp, exp, active})
    return token
  }

  fetch = async (input, init = {}) => {
    const url = new URL(input)
    this.requests.push({pathname: url.pathname, search: url.search})
    if (url.pathname === `/realms/${realm}/protocol/openid-connect/token/introspect`) {
      const expected = 'Basic ' + Buffer.from(CLIENT.id + ':' + CLIENT.secret).toString('base64')
      if (init.method !== 'POST' || init.headers?.authorization !== expected) return new Response(null, {status: 401})
      const token = new URLSearchParams(String(init.body)).get('token')
      const entry = this.#tokens.get(token)
      if (!entry?.active) return Response.json({active: false})
      return Response.json({
        active: true, typ: 'Bearer', iss: origin + '/realms/' + realm,
        sub: entry.sub, aud: entry.aud, azp: entry.azp, exp: entry.exp, session_state: 'sess-ZZ-1',
      })
    }
    if (!url.pathname.startsWith(`/admin/realms/${realm}/`)) return new Response(null, {status: 404})
    if (init.headers?.authorization !== 'Bearer service-token') return new Response(null, {status: 403})
    const rest = url.pathname.slice(`/admin/realms/${realm}`.length)
    const roles = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(rest)
    if (roles) {
      const user = this.users.get(decodeURIComponent(roles[1]))
      return user ? Response.json((user.roles ?? []).map(name => ({name}))) : new Response(null, {status: 404})
    }
    const one = /^\/users\/([^/]+)$/.exec(rest)
    if (one) {
      const id = decodeURIComponent(one[1])
      const wait = this.delays[id] ?? 0
      if (wait) await new Promise(resolve => setTimeout(resolve, wait))
      if (this.failUsers) return new Response(null, {status: 500})
      const user = this.users.get(id)
      if (!user) return new Response(null, {status: 404})
      return Response.json({id: user.id, username: user.id + '@ornek.test', email: user.id + '@ornek.test', attributes: user.attributes})
    }
    if (rest === '/events') {
      if (this.invalidPage) return Response.json({error: 'incomplete'})
      // This stand-in ignores the type filter on purpose. The report must check the type itself.
      const first = Number(url.searchParams.get('first') ?? 0)
      const max = Math.min(Number(url.searchParams.get('max') ?? 100), this.pageSize)
      const list = [...this.events].sort((a, b) => b.time - a.time)
      return Response.json(list.slice(first, first + max))
    }
    return new Response(null, {status: 404})
  }
}

const admin = (id, tenant, {until = '2027-01-31T00:00:00Z', roles} = {}) => ({
  id,
  attributes: {idp_tenant: [tenant], idpassOrgAdminUntil: [until]},
  roles: roles ?? ['idpass-org-admin', 'idpass-org-admin:' + tenant],
})
const member = (id, tenant) => ({id, attributes: {idp_tenant: [tenant]}, roles: []})

const failure = (id, userId, time) => ({
  id, type: 'LOGIN_ERROR', realmId: realm, clientId: 'idpass-portal', userId, time: at(time),
  error: 'invalid_user_credentials', ipAddress: '198.51.100.7', sessionId: 'sess-ZZ-' + id,
  details: {username: userId + '@ornek.test', password: 'Parola-ZZ-111'},
})

function trial(options = {}) {
  const keycloak = new LocalKeycloak({
    users: [
      admin('ada-yonetici', 'ada'),
      member('ada-uye-1', 'ada'),
      member('ada-uye-2', 'ada'),
      admin('bora-yonetici', 'bora'),
      member('bora-uye', 'bora'),
      admin('eski-yonetici', 'ada', {until: '2026-12-01T00:00:00Z'}),
      // The idp_tenant value says ada, but the scoped realm role is missing.
      admin('genel-yonetici', 'ada', {roles: ['idpass-org-admin']}),
    ],
    events: [
      failure('ada-1', 'ada-uye-1', '2026-12-23T08:00:00.000Z'),
      failure('ada-2', 'ada-uye-2', '2026-12-23T09:30:00.000Z'),
      // The same event twice must count once.
      failure('ada-2', 'ada-uye-2', '2026-12-23T09:30:00.000Z'),
      failure('bora-1', 'bora-uye', '2026-12-23T10:00:00.000Z'),
      // A successful sign-in is not a failure.
      {...failure('ada-ok', 'ada-uye-1', '2026-12-23T11:00:00.000Z'), type: 'LOGIN', error: undefined},
      // A failure without an account belongs to no organization.
      {...failure('bilinmeyen', undefined, '2026-12-23T12:00:00.000Z'), userId: undefined},
      // A failure of a deleted account cannot be placed in an organization.
      failure('silinen', 'silinmis-uye', '2026-12-23T12:30:00.000Z'),
      // Outside the day.
      failure('ada-dun', 'ada-uye-1', '2026-12-22T20:59:59.999Z'),
      failure('ada-yarin', 'ada-uye-1', DAY_END),
    ],
    ...options,
  })
  const handler = createSecurityReport({
    organizationAt: async ({subject}) => ({
      'ada-uye-1': 'ada', 'ada-uye-2': 'ada', 'bora-uye': 'bora',
    })[subject] ?? null,
    url: origin, realm, serviceToken: async () => 'service-token', client: async () => CLIENT,
    applications: ['idpass-yonetim'], fetch: keycloak.fetch, now: () => now,
  })
  return {keycloak, handler}
}

const ask = (handler, token, query = {from: DAY_START, to: DAY_END}) => {
  const url = new URL('http://localhost:3000/organization/security-report')
  for (const [key, value] of Object.entries(query)) url.searchParams.set(key, value)
  return handler(new Request(url, {headers: token ? {authorization: 'Bearer ' + token} : {}}))
}

const ADA_DAY = {organization: 'ada', from: DAY_START, to: DAY_END, total: 2, days: [
  {date: '2026-12-23', label: '23 Aralık 2026 Çarşamba', failures: 2},
]}

test('ID-179-A Ada yöneticisi ve iki başarısız giriş: Ada raporunda toplam iki görünür', async () => {
  const {keycloak, handler} = trial()
  const response = await ask(handler, keycloak.signIn('ada-yonetici'))
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const text = await response.text()
  assert.deepEqual(JSON.parse(text), ADA_DAY)
  for (const secret of SECRETS) assert.ok(!text.includes(secret), secret)
  for (const key of ['userId', 'username', 'email', 'ipAddress', 'session', 'details', 'bora']) assert.ok(!text.includes(key), key)

  // Keycloak checks the token. The report asks only for failed sign-ins.
  assert.ok(keycloak.requests.some(request => request.pathname.endsWith('/token/introspect')))
  const query = keycloak.requests.find(request => request.pathname.endsWith('/events'))
  assert.deepEqual(new URLSearchParams(query.search).getAll('type'), ['LOGIN_ERROR'])

  // Small pages still reach every event.
  const paged = trial({pageSize: 1})
  assert.deepEqual(await (await ask(paged.handler, paged.keycloak.signIn('ada-yonetici'))).json(), ADA_DAY)

  // The start time counts. The end time does not.
  const edge = await ask(handler, keycloak.signIn('ada-yonetici'), {from: '2026-12-23T08:00:00.000Z', to: '2026-12-23T09:30:00.000Z'})
  assert.equal((await edge.json()).total, 1)

  // A period of exactly 31 days is allowed.
  const month = await ask(handler, keycloak.signIn('ada-yonetici'), {from: '2026-11-22T21:00:00.000Z', to: DAY_END})
  assert.equal(month.status, 200)
  assert.equal((await month.json()).total, 3)
})

test('ID-179-A iki kurumun yöneticisi aynı anda sorunca her biri kendi sayısını görür', async () => {
  // Ada's member records arrive later, so the two requests overlap.
  const {keycloak, handler} = trial({delays: {'ada-uye-1': 15, 'ada-uye-2': 5}})
  const [ada, bora, adaAgain] = await Promise.all([
    ask(handler, keycloak.signIn('ada-yonetici')),
    ask(handler, keycloak.signIn('bora-yonetici')),
    ask(handler, keycloak.signIn('ada-yonetici')),
  ])
  assert.deepEqual(await ada.json(), ADA_DAY)
  assert.deepEqual(await adaAgain.json(), ADA_DAY)
  assert.deepEqual(await bora.json(), {organization: 'bora', from: DAY_START, to: DAY_END, total: 1, days: [
    {date: '2026-12-23', label: '23 Aralık 2026 Çarşamba', failures: 1},
  ]})
})

test('ID-179-B başka kurumun rapor isteği: veri dönmez', async () => {
  const {keycloak, handler} = trial()
  const before = keycloak.requests.length
  const response = await ask(handler, keycloak.signIn('ada-yonetici'), {organization: 'bora', from: DAY_START, to: DAY_END})
  assert.equal(response.status, 403)
  const text = await response.text()
  assert.deepEqual(JSON.parse(text), {error: 'Bu raporu yalnız kendi kurumunun yöneticisi görür'})
  for (const word of ['total', 'days', 'failures', 'bora']) assert.ok(!text.includes(word), word)
  assert.ok(!keycloak.requests.slice(before).some(request => request.pathname.endsWith('/events')))

  // The admin's own organization in the address is allowed.
  const own = await ask(handler, keycloak.signIn('ada-yonetici'), {organization: 'ada', from: DAY_START, to: DAY_END})
  assert.deepEqual(await own.json(), ADA_DAY)
})

test('ID-179-B yetkisi olmayan kişi, uygulama veya süre veri almaz', async () => {
  const {keycloak, handler} = trial()
  const before = keycloak.requests.length
  const refused = [
    [keycloak.signIn('ada-uye-1'), 403],
    [keycloak.signIn('eski-yonetici'), 403],
    [keycloak.signIn('genel-yonetici'), 403],
    [keycloak.signIn('ada-yonetici', {azp: 'baska-uygulama'}), 403],
    [keycloak.signIn('ada-yonetici', {active: false}), 401],
    [keycloak.signIn('ada-yonetici', {exp: now / 1000}), 401],
    ['sahte-anahtar', 401],
    [undefined, 401],
  ]
  for (const [token, status] of refused) {
    const response = await ask(handler, token)
    assert.equal(response.status, status, String(token))
    assert.ok(!(await response.text()).includes('total'))
  }
  assert.ok(!keycloak.requests.slice(before).some(request => request.pathname.endsWith('/events')))

  // Periods that are empty, reversed, unclear or longer than 31 days are refused.
  const token = keycloak.signIn('ada-yonetici')
  for (const query of [
    {from: DAY_END, to: DAY_END},
    {from: DAY_END, to: DAY_START},
    {from: '2026-11-22T20:59:59.999Z', to: DAY_END},
    {from: '2026-12-23', to: DAY_END},
    {to: DAY_END},
  ]) {
    assert.equal((await ask(handler, token, query)).status, 400, JSON.stringify(query))
  }
  assert.equal((await handler(new Request('http://localhost:3000/organization/security-report', {method: 'POST'}))).status, 405)
})

test('ID-179-B Keycloak yanıt vermezse eksik rapor dönmez', async () => {
  const {keycloak, handler} = trial({failUsers: true})
  const response = await ask(handler, keycloak.signIn('ada-yonetici'))
  assert.equal(response.status, 502)
  assert.deepEqual(await response.json(), {error: 'Güvenlik özeti şu anda hazırlanamıyor'})

  // A wrong client secret is not a valid sign-in check. It fails closed.
  const tokens = new KeycloakTokenIntrospection({
    issuer: origin + '/realms/' + realm, client: async () => ({id: CLIENT.id, secret: 'yanlis'}),
    fetch: keycloak.fetch, now: () => now,
  })
  await assert.rejects(tokens.check(keycloak.signIn('ada-yonetici')))
  assert.throws(() => new OrganizationSecurityReport({keycloak: {}, tokens, applications: ['idpass-yonetim']}), TypeError)
})

test('ID-179 başka hedef için verilen belirteç rapor açamaz', async () => {
  const {handler, keycloak} = trial()
  for (const aud of [null, 'other', ['other']]) {
    assert.equal((await ask(handler, keycloak.signIn('ada-yonetici', {aud}))).status, 401)
  }
  assert.equal(keycloak.requests.some(r => r.pathname.endsWith('/events')), false)
})

test('ID-179 eksik kayıt sayfası sıfır giriş sayılmaz', async () => {
  const {handler, keycloak} = trial()
  keycloak.invalidPage = true
  assert.equal((await ask(handler, keycloak.signIn('ada-yonetici'))).status, 502)
})

test('ID-179 üyenin bugünkü kurumu geçmiş girişlerin sahibini değiştirmez', async () => {
  const {handler, keycloak} = trial()
  keycloak.users.set('ada-uye-1', member('ada-uye-1', 'bora'))
  const history = await ask(handler, keycloak.signIn('ada-yonetici', {aud: [CLIENT.id]}))
  assert.deepEqual(await history.json(), ADA_DAY)
})
