import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass, ProtectedPage} from '@atonota/idpass'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const clientId = 'idpass-local'
const issuer = `${origin}/realms/${realm}`
const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak 26 user sessions and the Account REST API devices endpoint.
class LocalKeycloak {
  now = 1_700_000_000
  requests = []
  #sessions = new Map()
  #seq = 0

  signIn(subject, agent) {
    const id = 'sid-' + (++this.#seq)
    const token = 'raw-token-' + id
    this.#sessions.set(id, {id, subject, token, started: this.now, lastAccess: this.now, ...agent})
    return {id, token}
  }

  refresh(id) {
    const session = this.#sessions.get(id)
    if (!session) throw new Error('session ended')
    session.lastAccess = this.now
    session.token = 'raw-token-' + id + '-' + this.now
    return session.token
  }

  end(id) { this.#sessions.delete(id) }

  fetch = async (url, init) => {
    this.requests.push({url, init})
    assert.equal(url, `${issuer}/account/sessions/devices`)
    assert.equal(init.method, 'GET')
    assert.equal(init.credentials, 'omit')
    const bearer = init.headers.Authorization?.replace(/^Bearer /, '')
    const caller = [...this.#sessions.values()].find(session => session.token === bearer)
    if (!caller) return {ok: false, status: 401, json: async () => ({})}
    const own = [...this.#sessions.values()].filter(session => session.subject === caller.subject)
    const devices = new Map()
    for (const session of own) {
      const key = session.os + '|' + session.browser
      const device = devices.get(key) ?? {id: 'device-' + key, os: session.os, osVersion: 'Unknown',
        device: 'Other', browser: session.browser, mobile: false, current: false, lastAccess: 0, sessions: []}
      device.sessions.push({id: session.id, ipAddress: session.ip, started: session.started,
        lastAccess: session.lastAccess, expires: session.started + 36000, browser: session.browser,
        current: session.id === caller.id, clients: [{clientId, clientName: 'idpass'}]})
      device.current ||= session.id === caller.id
      device.lastAccess = Math.max(device.lastAccess, session.lastAccess)
      devices.set(key, device)
    }
    return {ok: true, status: 200, json: async () => [...devices.values()]}
  }
}

// One browser with its own keycloak-js adapter.
function browser(server, subject, agent) {
  let sid
  const adapter = {
    authServerUrl: origin, realm, clientId, authenticated: false,
    init: async () => false,
    login: async () => {
      const session = server.signIn(subject, agent)
      sid = session.id
      adapter.token = session.token
      adapter.authenticated = true
      adapter.tokenParsed = {iss: issuer, sub: subject, azp: clientId, sid,
        exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    },
    updateToken: async () => { adapter.token = server.refresh(sid); return true },
    logout: async () => { server.end(sid) },
    clearToken: () => { adapter.authenticated = false; adapter.token = undefined; adapter.tokenParsed = undefined },
  }
  const auth = new Idpass(adapter, {returnTo, fetch: server.fetch})
  return {auth, adapter, login(next) { if (next) subject = next; return auth.login() }}
}

const firefox = {os: 'Linux', browser: 'Firefox/133', ip: '10.0.0.1'}
const chrome = {os: 'Windows', browser: 'Chrome/131', ip: '10.0.0.2'}
const safari = {os: 'Mac OS X', browser: 'Safari/18', ip: '10.0.0.3'}

test('ID-32-A ilk hesap iki etkin oturumu ve mevcut cihazı görür', async () => {
  const server = new LocalKeycloak()
  const first = browser(server, 'user-1', firefox)
  const second = browser(server, 'user-1', chrome)
  const other = browser(server, 'user-2', safari)
  await first.login()
  server.now += 60
  await second.login()
  await other.login()
  server.now += 120

  const page = new ProtectedPage(first.auth, () => first.auth.sessions())
  const devices = await page.open()

  assert.equal(devices.length, 2)
  const sessions = devices.flatMap(device => device.sessions)
  assert.equal(sessions.length, 2)
  const current = devices.filter(device => device.current)
  assert.equal(current.length, 1)
  assert.equal(current[0].browser, 'Firefox/133')
  assert.equal(current[0].sessions[0].current, true)
  assert.equal(current[0].lastAccess, server.now * 1000)
  const remote = devices.find(device => !device.current)
  assert.equal(remote.browser, 'Chrome/131')
  assert.equal(remote.lastAccess, (server.now - 120) * 1000)
  assert.deepEqual(remote.sessions[0].apps, ['idpass'])

  const shown = JSON.stringify(page.content)
  assert.doesNotMatch(shown, /sid-|raw-token|device-/)
  assert.equal(Object.isFrozen(devices[0].sessions[0]), true)
})

test('ID-32-B ikinci hesaba geçince ilk hesabın cihazları görünmez', async () => {
  const server = new LocalKeycloak()
  const first = browser(server, 'user-1', firefox)
  const second = browser(server, 'user-1', chrome)
  const other = browser(server, 'user-2', safari)
  await first.login()
  await second.login()
  await other.login()

  const page = new ProtectedPage(first.auth, () => first.auth.sessions())
  assert.equal((await page.open()).length, 2)

  await first.auth.logout()
  assert.equal(page.content, null)
  await first.login('user-2')

  const devices = await page.open()
  const shown = JSON.stringify(devices)
  assert.doesNotMatch(shown, /Chrome|10\.0\.0\.2/)
  assert.equal(devices.flatMap(device => device.sessions).filter(session => session.current).length, 1)
  assert.equal(devices.find(device => device.current).browser, 'Firefox/133')
  assert.equal(devices.flatMap(device => device.sessions).length, 2)

  const third = await other.auth.sessions()
  assert.doesNotMatch(JSON.stringify(third), /Chrome|10\.0\.0\.2/)
  assert.equal(third.find(device => device.current).browser, 'Safari/18')

  const guest = browser(server, 'user-1', chrome)
  await guest.auth.start()
  await assert.rejects(guest.auth.sessions(), {message: 'Giriş gerekli'})
})

test('ID-32 hesap değişirken gelen eski liste gösterilmez', async () => {
  const server = new LocalKeycloak()
  const first = browser(server, 'user-1', firefox)
  await first.login()
  let release
  const gate = new Promise(resolve => { release = resolve })
  const realFetch = server.fetch
  server.fetch = async (...args) => { await gate; return realFetch(...args) }
  const auth = new Idpass(first.adapter, {returnTo, fetch: (...args) => server.fetch(...args)})
  await auth.start()
  const loading = auth.sessions()
  await new Promise(resolve => setImmediate(resolve))
  await auth.logout()
  release()
  await assert.rejects(loading, /Oturum değişti|Hesap hizmeti yanıt vermedi/)
})
