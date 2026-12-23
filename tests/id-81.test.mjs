import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const clientId = realm.clients[0].clientId
const returnTo = realm.clients[0].redirectUris[0]

// Stands in for Keycloak 26 sessions and the Account REST API. Each test builds its own copy.
class LocalKeycloak {
  #sessions = new Map()
  #tokens = new Map()
  #seq = 0
  requests = []

  signIn(subject) {
    const id = 'session-' + (++this.#seq)
    this.#sessions.set(id, subject)
    return id
  }

  #mint(sessionId) {
    const token = 'token-' + (++this.#seq)
    this.#tokens.set(token, sessionId)
    return token
  }

  sessionsOf(subject) {
    return [...this.#sessions.values()].filter(owner => owner === subject).length
  }

  // DELETE /realms/{realm}/account/sessions: Keycloak takes the person from the bearer token.
  fetch = async (url, init = {}) => {
    this.requests.push({url, method: init.method})
    const parsed = new URL(url)
    const sessionId = this.#tokens.get(String(init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    const subject = this.#sessions.get(sessionId)
    if (!subject) return {ok: false, status: 401}
    if (parsed.origin !== origin || parsed.pathname !== `/realms/${realm.realm}/account/sessions` ||
        init.method !== 'DELETE') return {ok: false, status: 404}
    const keepCurrent = parsed.searchParams.get('current') !== 'true'
    for (const [id, owner] of [...this.#sessions]) {
      if (owner === subject && !(keepCurrent && id === sessionId)) this.#sessions.delete(id)
    }
    return {ok: true, status: 204}
  }

  // keycloak-js 26 surface for one device that already finished login.
  device(sessionId) {
    const keycloak = this
    const sessions = this.#sessions
    const subject = sessions.get(sessionId)
    const issue = adapter => {
      adapter.token = keycloak.#mint(sessionId)
      adapter.tokenParsed = {iss: issuer, sub: subject, azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
      adapter.authenticated = true
    }
    return {
      authServerUrl: origin, realm: realm.realm, clientId, authenticated: false,
      async init() { issue(this); return true },
      async updateToken() {
        if (!sessions.has(sessionId)) throw new Error('session not active')
        issue(this)
        return true
      },
      async login() { throw new Error('this test does not sign in again') },
      async logout(options) {
        assert.equal(options.redirectUri, returnTo)
        sessions.delete(sessionId)
      },
      clearToken() {
        this.authenticated = false
        this.token = undefined
        this.tokenParsed = undefined
      },
    }
  }
}

async function openDevice(keycloak, subject) {
  const app = new Idpass(keycloak.device(keycloak.signIn(subject)), {returnTo, fetch: keycloak.fetch})
  await app.start()
  assert.equal(app.state.status, 'authenticated')
  return app
}

test('ID-81-A kullanıcının üç cihazı: toplu çıkıştan sonra üçü de yeniden giriş ister', async () => {
  const keycloak = new LocalKeycloak()
  const devices = [
    await openDevice(keycloak, 'user-ayse'),
    await openDevice(keycloak, 'user-ayse'),
    await openDevice(keycloak, 'user-ayse'),
  ]
  assert.equal(keycloak.sessionsOf('user-ayse'), 3)

  const state = await devices[0].logoutAll()

  assert.equal(state.status, 'guest')
  assert.equal(devices[0].identity, null)
  assert.equal(keycloak.sessionsOf('user-ayse'), 0)
  assert.deepEqual(keycloak.requests.map(r => r.method + ' ' + new URL(r.url).pathname),
    [`DELETE /realms/${realm.realm}/account/sessions`])
  await assert.rejects(devices[0].authorize(), {message: 'Giriş gerekli'})
  for (const other of devices.slice(1)) {
    await assert.rejects(other.authorize(), {message: 'Yeniden giriş gerekli'})
    assert.equal(other.state.status, 'expired')
    assert.equal(other.identity, null)
  }
})

test('ID-81-B başkasının bağlı cihazı: toplu çıkış diğer hesabı etkilemez', async () => {
  const keycloak = new LocalKeycloak()
  const mine = await openDevice(keycloak, 'user-ayse')
  const second = await openDevice(keycloak, 'user-ayse')
  const theirs = await openDevice(keycloak, 'user-mehmet')

  await mine.logoutAll()

  assert.equal(keycloak.sessionsOf('user-ayse'), 0)
  await assert.rejects(second.authorize(), {message: 'Yeniden giriş gerekli'})
  assert.equal(keycloak.sessionsOf('user-mehmet'), 1)
  const state = await theirs.authorize()
  assert.equal(state.authenticated, true)
  assert.deepEqual(theirs.identity, {issuer, subject: 'user-mehmet'})
})

test('ID-81 hesap hizmeti yanıt vermezse oturumlar kapanmış sayılmaz', async () => {
  const keycloak = new LocalKeycloak()
  const app = new Idpass(keycloak.device(keycloak.signIn('user-ayse')), {
    returnTo, fetch: async () => ({ok: false, status: 503}),
  })
  await app.start()
  await assert.rejects(app.logoutAll(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.equal(keycloak.sessionsOf('user-ayse'), 1)
  const state = await app.authorize()
  assert.equal(state.authenticated, true)
})

test('ID-81 girişsiz istemci toplu çıkış isteği göndermez', async () => {
  let calls = 0
  const app = new Idpass({authServerUrl: origin, realm: realm.realm, clientId, init: async () => false}, {
    returnTo, fetch: async () => { calls++; return {ok: true} },
  })
  await app.start()
  await assert.rejects(app.logoutAll(), {message: 'Giriş gerekli'})
  assert.equal(calls, 0)
})

for (const step of ['refresh', 'request']) {
  test('Hesap değişince toplu çıkış durur ' + step, async () => {
    let requests = 0
    let logouts = 0
    const adapter = {
      authServerUrl: origin, realm: realm.realm, clientId, authenticated: true,
      tokenParsed: {iss: issuer, sub: 'initial', azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true},
      token: 'first',
      async init() { return true },
      async updateToken() { if (step === 'refresh') change() },
      async logout() { logouts++ },
      clearToken() { adapter.token = undefined },
    }
    function change() { adapter.token = 'second'; adapter.tokenParsed.sub = 'later' }
    const app = new Idpass(adapter, {returnTo, fetch: async () => {
      requests++
      change()
      return {ok: true}
    }})
    await app.start()
    await assert.rejects(app.logoutAll())
    assert.equal(requests, step === 'refresh' ? 0 : 1)
    assert.equal(logouts, 0)
    assert.equal(adapter.token, 'second')
  })
}
