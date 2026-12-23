import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {KeycloakDevices, RecognizedDevices} from '@atonota/idpass/devices'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const clientId = 'idpass-local'
const issuer = `${origin}/realms/${realm}`
const returnTo = 'http://localhost:5173/'
const accountPath = `/realms/${realm}/account`

// Stands in for Keycloak 26: the auth-cookie step and the Account REST API session endpoints.
// A browser with a live SSO session signs in without proof. Otherwise Keycloak asks for the password.
// Each test builds its own instance, so the two examples never share state.
class LocalKeycloak {
  sessions = new Map() // session id -> {subject, browser}
  requests = []
  #tokens = new Map()
  #seq = 0

  // Keycloak's browser flow: auth-cookie first, the password form only when no session exists.
  signIn(subject, browser) {
    const live = [...this.sessions.entries()].find(([, s]) => s.subject === subject && s.browser === browser)
    if (live) return {proofRequired: false, sessionId: live[0]}
    const sessionId = 'oturum-' + (++this.#seq)
    this.sessions.set(sessionId, {subject, browser})
    return {proofRequired: true, sessionId}
  }

  adapter(subject, browser) {
    const keycloak = this
    return {
      authServerUrl: origin, realm, clientId, authenticated: false,
      async init() { return false },
      async updateToken() { return true },
      async login() {
        const {sessionId} = keycloak.signIn(subject, browser)
        const token = 'at-' + (++keycloak.#seq)
        keycloak.#tokens.set(token, {subject, sessionId})
        this.authenticated = true
        this.token = token
        this.tokenParsed = {iss: issuer, sub: subject, azp: clientId, sid: sessionId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
      },
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
    }
  }

  fetch = async (url, init = {}) => {
    const {pathname} = new URL(url)
    this.requests.push({method: init.method, pathname, credentials: init.credentials})
    const caller = this.#tokens.get((init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    if (!caller || !this.sessions.has(caller.sessionId)) return new Response(null, {status: 401})
    if (init.method === 'GET' && pathname === `${accountPath}/sessions/devices`) {
      const devices = new Map()
      for (const [id, s] of this.sessions) {
        if (s.subject !== caller.subject) continue
        if (!devices.has(s.browser)) devices.set(s.browser, {id: 'cihaz-' + s.browser, browser: s.browser, os: 'Linux', lastAccess: 1, sessions: []})
        devices.get(s.browser).sessions.push({id, current: id === caller.sessionId})
      }
      return Response.json([...devices.values()].map(d => ({...d, current: d.sessions.some(s => s.current)})))
    }
    const match = pathname.match(/^\/realms\/[^/]+\/account\/sessions\/([^/]+)$/)
    if (init.method === 'DELETE' && match) {
      const id = decodeURIComponent(match[1])
      if (this.sessions.get(id)?.subject !== caller.subject) return new Response(null, {status: 404})
      this.sessions.delete(id)
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

async function signedIn(keycloak, subject, browser) {
  const adapter = keycloak.adapter(subject, browser)
  const auth = new Idpass(adapter, {returnTo})
  await auth.login()
  return {auth, devices: new RecognizedDevices(auth, new KeycloakDevices(adapter, {fetch: keycloak.fetch}))}
}

test('ID-120-A önceden güvenilen tarayıcı: sonraki girişte ek kanıt istenir', async () => {
  const keycloak = new LocalKeycloak()
  assert.equal(keycloak.signIn('kullanici-a', 'Firefox').proofRequired, true)
  assert.equal(keycloak.signIn('kullanici-a', 'Firefox').proofRequired, false)
  const {devices} = await signedIn(keycloak, 'kullanici-a', 'Chrome')

  await devices.load()
  assert.deepEqual(devices.state.devices.map(d => [d.id, d.current]), [['cihaz-Firefox', false], ['cihaz-Chrome', true]])

  await devices.forget('cihaz-Firefox')
  assert.equal(devices.state.status, 'ready')
  assert.deepEqual(devices.state.devices.map(d => d.id), ['cihaz-Chrome'])
  assert.equal(keycloak.signIn('kullanici-a', 'Firefox').proofRequired, true)

  const deletes = keycloak.requests.filter(r => r.method === 'DELETE')
  assert.deepEqual(deletes.map(r => r.pathname), [`${accountPath}/sessions/oturum-1`])
  assert.ok(keycloak.requests.every(r => r.credentials === 'omit'))
  const shown = JSON.stringify(devices.state)
  assert.ok(!shown.includes('at-') && !shown.includes('oturum-'))
})

test('ID-120-B diğer kayıtlı cihaz: kaydı korunur', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.signIn('kullanici-b', 'Firefox')
  keycloak.signIn('kullanici-b', 'Safari')
  keycloak.signIn('baska-kullanici', 'Firefox')
  const {devices} = await signedIn(keycloak, 'kullanici-b', 'Chrome')

  await devices.load()
  await devices.forget('cihaz-Firefox')

  assert.deepEqual(devices.state.devices.map(d => d.id), ['cihaz-Safari', 'cihaz-Chrome'])
  assert.equal(keycloak.signIn('kullanici-b', 'Safari').proofRequired, false)
  assert.equal(keycloak.signIn('baska-kullanici', 'Firefox').proofRequired, false)

  // The device in use and unknown devices are refused without touching any session.
  await assert.rejects(devices.forget('cihaz-Chrome'), {code: 'CURRENT_DEVICE'})
  await assert.rejects(devices.forget('cihaz-Firefox'), {code: 'DEVICE_NOT_FOUND'})
  assert.equal(devices.state.status, 'ready')
  assert.equal(keycloak.requests.filter(r => r.method === 'DELETE').length, 1)
  assert.equal(keycloak.signIn('kullanici-b', 'Chrome').proofRequired, false)
})

test('ID-120 oturum yoksa cihaz listesi istenmez', async () => {
  const keycloak = new LocalKeycloak()
  const adapter = keycloak.adapter('kimse', 'Chrome')
  const auth = new Idpass(adapter, {returnTo})
  const devices = new RecognizedDevices(auth, new KeycloakDevices(adapter, {fetch: keycloak.fetch}))
  await assert.rejects(devices.load())
  assert.equal(keycloak.requests.length, 0)
  assert.equal(devices.state.status, 'idle')
})
