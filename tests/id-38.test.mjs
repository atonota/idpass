import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {OrganizationLoginHistory, organizationHistoryHandler} from '@atonota/idpass/history'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const day = Date.UTC(2026, 11, 23, 9, 0)
const realmConfig = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))

// Synthetic values only. Each one is easy to find if it leaks into an answer.
const SECRETS = ['Parola-ZZ-111', '482913', 'oturum-anahtari-ZZ', 'kod-ZZ-', '198.51.100.', 'sess-ZZ-', 'service-token', 'at-']

// Stands in for Keycloak 26: userinfo, users, realm role mappings and the admin events API.
class LocalKeycloak {
  requests = []
  #tokens = new Map()

  constructor({users, events, pageSize = 100}) {
    this.users = new Map(users.map(user => [user.id, user]))
    this.events = events
    this.pageSize = pageSize
  }

  signIn(subject) {
    const token = 'at-' + subject + '-' + this.#tokens.size
    this.#tokens.set(token, subject)
    return token
  }

  fetch = async (input, init = {}) => {
    const url = new URL(input)
    const auth = (init.headers?.authorization ?? '').replace(/^Bearer /, '')
    this.requests.push({pathname: url.pathname, search: url.search})
    if (url.pathname === `/realms/${realm}/protocol/openid-connect/userinfo`) {
      const subject = this.#tokens.get(auth)
      return subject ? Response.json({sub: subject}) : new Response(null, {status: 401})
    }
    if (!url.pathname.startsWith(`/admin/realms/${realm}/`)) return new Response(null, {status: 404})
    if (auth !== 'service-token') return new Response(null, {status: 403})
    const rest = url.pathname.slice(`/admin/realms/${realm}`.length)
    const roles = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(rest)
    if (roles) {
      const user = this.users.get(decodeURIComponent(roles[1]))
      return user ? Response.json((user.roles ?? []).map(name => ({name}))) : new Response(null, {status: 404})
    }
    const one = /^\/users\/([^/]+)$/.exec(rest)
    if (one) {
      const user = this.users.get(decodeURIComponent(one[1]))
      if (!user) return new Response(null, {status: 404})
      return Response.json({id: user.id, username: user.username, attributes: user.attributes ?? {}, credentials: [{value: 'Parola-ZZ-111'}]})
    }
    if (rest === '/events') {
      // Keycloak cannot filter by organization. It returns every sign-in of the realm, newest first.
      const types = url.searchParams.getAll('type')
      const first = Number(url.searchParams.get('first') ?? 0)
      const max = Math.min(Number(url.searchParams.get('max') ?? 100), this.pageSize)
      const list = this.events
        .filter(event => !types.length || types.includes(event.type))
        .sort((a, b) => b.time - a.time)
      return Response.json(list.slice(first, first + max))
    }
    return new Response(null, {status: 404})
  }
}

const member = (id, tenant, roles = []) => ({id, username: id + '@ornek.test', attributes: {idp_tenant: [tenant]}, roles})

function signIn(id, userId, minutes, clientId, extra = {}) {
  return {
    id, type: 'LOGIN', realmId: realm, clientId, userId, time: day + minutes * 60000,
    ipAddress: '198.51.100.' + minutes, sessionId: 'sess-ZZ-' + id,
    details: {
      auth_method: 'openid-connect', code_id: 'kod-ZZ-' + id, username: userId + '@ornek.test',
      password: 'Parola-ZZ-111', otp: '482913', session_key: 'oturum-anahtari-ZZ',
    },
    ...extra,
  }
}
const failure = (id, userId, minutes, clientId) => signIn(id, userId, minutes, clientId, {type: 'LOGIN_ERROR', error: 'invalid_user_credentials'})

function trial({pageSize} = {}) {
  const keycloak = new LocalKeycloak({
    pageSize,
    users: [
      member('denetci-a', 'kurum-a', ['idpass-org-auditor']),
      member('calisan-a1', 'kurum-a'),
      member('calisan-a2', 'kurum-a'),
      member('denetci-b', 'kurum-b', ['idpass-org-auditor']),
      member('calisan-b1', 'kurum-b'),
    ],
    events: [
      signIn('a-ok-1', 'calisan-a1', 0, 'idpass-portal'),
      failure('a-err-1', 'calisan-a1', 10, 'idpass-portal'),
      signIn('b-ok-1', 'calisan-b1', 15, 'kurum-b-gizli-uygulama'),
      failure('b-err-1', 'calisan-b1', 20, 'kurum-b-gizli-uygulama'),
      signIn('a-ok-2', 'calisan-a2', 30, 'idpass-local'),
      failure('a-err-2', 'calisan-a2', 40, 'idpass-local-second'),
      // A failure with an unknown user name has no account, so it belongs to no organization.
      {...failure('bilinmeyen', undefined, 45, 'idpass-portal'), userId: undefined},
      // Refreshes are not sign-ins.
      signIn('a-refresh', 'calisan-a1', 50, 'idpass-portal', {type: 'REFRESH_TOKEN'}),
    ],
  })
  const admin = new KeycloakAdmin({url: origin, realm, token: async () => 'service-token', fetch: keycloak.fetch})
  const handler = organizationHistoryHandler(new OrganizationLoginHistory({keycloak: admin, timeZone: 'UTC'}))
  return {keycloak, handler}
}

const ask = (handler, token, path = '/organization/login-history') => handler(new Request('http://localhost:3000' + path, {
  headers: token ? {authorization: 'Bearer ' + token} : {},
}))

const FIRST_ORG = [
  {organization: 'kurum-a', time: '2026-12-23T09:40:00.000Z', when: '23 Aralık 2026 Çarşamba 09:40', application: 'idpass-local-second', result: 'failure'},
  {organization: 'kurum-a', time: '2026-12-23T09:30:00.000Z', when: '23 Aralık 2026 Çarşamba 09:30', application: 'idpass-local', result: 'success'},
  {organization: 'kurum-a', time: '2026-12-23T09:10:00.000Z', when: '23 Aralık 2026 Çarşamba 09:10', application: 'idpass-portal', result: 'failure'},
  {organization: 'kurum-a', time: '2026-12-23T09:00:00.000Z', when: '23 Aralık 2026 Çarşamba 09:00', application: 'idpass-portal', result: 'success'},
]

test('ID-38-A ilk kurumun giriş geçmişi: başarılı ve başarısız olayların zamanı ve uygulaması görünür', async () => {
  const {keycloak, handler} = trial()
  const response = await ask(handler, keycloak.signIn('denetci-a'))
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const body = await response.json()
  assert.equal(body.organization, 'kurum-a')
  assert.deepEqual(body.entries, FIRST_ORG)

  // The event query asks Keycloak for both successful and failed sign-ins.
  const query = keycloak.requests.find(request => request.pathname.endsWith('/events'))
  assert.deepEqual(new URLSearchParams(query.search).getAll('type'), ['LOGIN', 'LOGIN_ERROR'])

  // Keycloak records failed sign-ins only when LOGIN_ERROR is on. The auditor role exists in the realm.
  assert.ok(realmConfig.enabledEventTypes.includes('LOGIN'))
  assert.ok(realmConfig.enabledEventTypes.includes('LOGIN_ERROR'))
  assert.ok(realmConfig.roles.realm.some(role => role.name === 'idpass-org-auditor'))

  // Small pages still reach every event of the organization.
  const paged = trial({pageSize: 2})
  const pagedBody = await (await ask(paged.handler, paged.keycloak.signIn('denetci-a'))).json()
  assert.deepEqual(pagedBody.entries, FIRST_ORG)
})

test('ID-38-B çıktı diğer kurumu ve yapay gizli değerleri göstermez', async () => {
  const {keycloak, handler} = trial()

  // A forged organization in the address is ignored. Only the auditor's own organization counts.
  const response = await ask(handler, keycloak.signIn('denetci-a'), '/organization/login-history?organization=kurum-b')
  assert.equal(response.status, 200)
  const text = await response.text()
  for (const other of ['kurum-b', 'calisan-b1', 'kurum-b-gizli-uygulama', 'b-ok-1', 'b-err-1']) assert.ok(!text.includes(other), other)
  for (const secret of SECRETS) assert.ok(!text.includes(secret), secret)
  for (const key of ['password', 'otp', 'session', 'code', 'ipAddress', 'details', 'username', 'userId']) assert.ok(!text.includes(key), key)

  // The second organization's auditor sees only that organization.
  const second = await (await ask(handler, keycloak.signIn('denetci-b'))).json()
  assert.deepEqual(second.entries.map(entry => [entry.organization, entry.application, entry.result]), [
    ['kurum-b', 'kurum-b-gizli-uygulama', 'failure'],
    ['kurum-b', 'kurum-b-gizli-uygulama', 'success'],
  ])

  // A member without the auditor role gets nothing. Neither does a missing or unknown token.
  const before = keycloak.requests.length
  assert.equal((await ask(handler, keycloak.signIn('calisan-a1'))).status, 403)
  assert.equal((await ask(handler)).status, 401)
  assert.equal((await ask(handler, 'sahte-anahtar')).status, 401)
  assert.ok(!keycloak.requests.slice(before).some(request => request.pathname.endsWith('/events')))
})
