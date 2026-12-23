import test from 'node:test'
import assert from 'node:assert/strict'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {LoginHistory, loginHistoryHandler} from '@atonota/idpass/history'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const day = Date.UTC(2026, 11, 23, 9, 30)
const chromeWindows = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
const safariIphone = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1'
const firefoxLinux = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'

// Stands in for Keycloak 26: the userinfo endpoint and the admin events API.
// Each test builds its own instance, so the two examples never share events or tokens.
class LocalKeycloak {
  requests = []
  #tokens = new Map()
  // ignoreUserFilter imitates a server that returns every event. The product must still filter.
  constructor(events, {ignoreUserFilter = false} = {}) {
    this.events = events
    this.ignoreUserFilter = ignoreUserFilter
  }

  signIn(subject) {
    const token = 'at-' + subject + '-' + this.#tokens.size
    this.#tokens.set(token, subject)
    return token
  }

  fetch = async (input, init = {}) => {
    const url = new URL(input)
    const auth = (init.headers?.authorization ?? init.headers?.Authorization ?? '').replace(/^Bearer /, '')
    this.requests.push({pathname: url.pathname, search: url.search, auth})
    if (url.pathname === `/realms/${realm}/protocol/openid-connect/userinfo`) {
      const subject = this.#tokens.get(auth)
      return subject ? Response.json({sub: subject}) : new Response(null, {status: 401})
    }
    if (url.pathname === `/admin/realms/${realm}/events`) {
      if (auth !== 'service-token') return new Response(null, {status: 403})
      const user = url.searchParams.get('user')
      const type = url.searchParams.get('type')
      const list = this.events
        .filter(event => this.ignoreUserFilter || !user || event.userId === user)
        .filter(event => !type || event.type === type)
        .sort((a, b) => b.time - a.time)
      return Response.json(list)
    }
    return new Response(null, {status: 404})
  }
}

function service(keycloak) {
  const admin = new KeycloakAdmin({url: origin, realm, token: async () => 'service-token', fetch: keycloak.fetch})
  return loginHistoryHandler(new LoginHistory({keycloak: admin, timeZone: 'UTC'}))
}

const ask = (handler, token) => handler(new Request('http://localhost:3000/account/login-history', {
  headers: token ? {authorization: 'Bearer ' + token} : {},
}))

const event = (id, userId, minutes, agent, extra = {}) => ({
  id, type: 'LOGIN', realmId: realm, userId, time: day + minutes * 60000,
  ipAddress: '203.0.113.' + minutes, sessionId: 'session-' + id,
  details: {user_agent: agent, auth_method: 'openid-connect', code_id: 'code-' + id}, ...extra,
})

test('ID-119-A üç kişisel giriş olayı: üye kendi üç olayını görür', async () => {
  const keycloak = new LocalKeycloak([
    event('e1', 'uye-1', 0, chromeWindows),
    event('e2', 'uye-1', 60, safariIphone),
    event('e3', 'uye-1', 120, firefoxLinux),
  ])
  const handler = service(keycloak)
  const response = await ask(handler, keycloak.signIn('uye-1'))
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const body = await response.json()
  assert.deepEqual(body.entries, [
    {time: '2026-12-23T11:30:00.000Z', when: '23 Aralık 2026 Çarşamba 11:30', device: 'Firefox, Linux'},
    {time: '2026-12-23T10:30:00.000Z', when: '23 Aralık 2026 Çarşamba 10:30', device: 'Safari, iPhone'},
    {time: '2026-12-23T09:30:00.000Z', when: '23 Aralık 2026 Çarşamba 09:30', device: 'Chrome, Windows'},
  ])
  // The account comes from Keycloak, and the admin query asks only for that account's sign-ins.
  const query = keycloak.requests.find(request => request.pathname.endsWith('/events'))
  const params = new URLSearchParams(query.search)
  assert.equal(params.get('user'), 'uye-1')
  assert.equal(params.get('type'), 'LOGIN')
  // The answer carries no IP address, session id, code or token.
  const text = JSON.stringify(body)
  for (const secret of ['203.0.113', 'session-', 'code-', 'at-uye', 'service-token']) assert.ok(!text.includes(secret), secret)
})

test('ID-119-B başka kullanıcı numarası: başka hesabın etkinliği dönmez', async () => {
  const keycloak = new LocalKeycloak([
    event('own', 'uye-1', 0, chromeWindows),
    event('other-1', 'uye-2', 30, safariIphone),
    event('other-2', 'uye-2', 90, firefoxLinux),
    event('failed', 'uye-1', 100, firefoxLinux, {type: 'LOGIN_ERROR', error: 'invalid_user_credentials'}),
  ], {ignoreUserFilter: true})
  const handler = service(keycloak)
  const token = keycloak.signIn('uye-1')

  // A user number in the address is ignored. Only the signed-in account counts.
  const forged = await handler(new Request('http://localhost:3000/account/login-history?user=uye-2', {
    headers: {authorization: 'Bearer ' + token},
  }))
  assert.equal(forged.status, 200)
  const {entries} = await forged.json()
  assert.deepEqual(entries, [{time: '2026-12-23T09:30:00.000Z', when: '23 Aralık 2026 Çarşamba 09:30', device: 'Chrome, Windows'}])

  // Without a valid sign-in nothing is read from the event store.
  const before = keycloak.requests.length
  assert.equal((await ask(handler)).status, 401)
  assert.equal((await ask(handler, 'forged-token')).status, 401)
  assert.ok(!keycloak.requests.slice(before).some(request => request.pathname.endsWith('/events')))
})
