import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass, ProtectedPage} from '@atonota/idpass'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const clientId = 'idpass-local'
const issuer = `${origin}/realms/${realm}`
const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak 26 user sessions and the Account REST API sessions endpoints.
class LocalKeycloak {
  requests = []
  #sessions = new Map()
  #seq = 0

  signIn(subject, agent) {
    const id = 'sid-' + (++this.#seq)
    const token = 'raw-token-' + id
    this.#sessions.set(id, {id, subject, token, started: 1_700_000_000, lastAccess: 1_700_000_000, ...agent})
    return {id, token}
  }

  alive(id) { return this.#sessions.has(id) }

  refresh(id) {
    const session = this.#sessions.get(id)
    if (!session) throw new Error('session ended')
    session.token = 'raw-token-' + id + '-' + (++this.#seq)
    return session.token
  }

  end(id) { this.#sessions.delete(id) }

  #caller(init) {
    const bearer = init?.headers?.Authorization?.replace(/^Bearer /, '')
    return [...this.#sessions.values()].find(session => session.token === bearer)
  }

  fetch = async (url, init) => {
    this.requests.push({url, method: init.method})
    assert.equal(init.credentials, 'omit')
    const caller = this.#caller(init)
    if (!caller) return {ok: false, status: 401, json: async () => ({})}
    if (init.method === 'GET') {
      assert.equal(url, `${issuer}/account/sessions/devices`)
      const own = [...this.#sessions.values()].filter(session => session.subject === caller.subject)
      const devices = new Map()
      for (const session of own) {
        const device = devices.get(session.os) ?? {id: 'device-' + session.os, os: session.os, osVersion: 'Unknown',
          device: session.device, browser: session.browser, mobile: session.mobile, current: false, sessions: []}
        device.sessions.push({id: session.id, ipAddress: session.ip, started: session.started,
          lastAccess: session.lastAccess, expires: session.started + 36000, browser: session.browser,
          current: session.id === caller.id, clients: [{clientId, clientName: 'idpass'}]})
        device.current ||= session.id === caller.id
        devices.set(session.os, device)
      }
      return {ok: true, status: 200, json: async () => [...devices.values()]}
    }
    assert.equal(init.method, 'DELETE')
    const prefix = `${issuer}/account/sessions/`
    assert.ok(url.startsWith(prefix))
    const id = decodeURIComponent(url.slice(prefix.length))
    // Keycloak answers 204 either way and only ends a session that belongs to the caller.
    if (this.#sessions.get(id)?.subject === caller.subject) this.#sessions.delete(id)
    return {ok: true, status: 204, json: async () => { throw new Error('no body') }}
  }
}

// One device with its own keycloak-js adapter.
function device(server, subject, agent) {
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
  return {auth, adapter, get sid() { return sid }, login(next) { if (next) subject = next; return auth.login() }}
}

const computer = {os: 'Windows', browser: 'Chrome/131', device: 'Other', mobile: false, ip: '10.0.0.1'}
const phone = {os: 'Android', browser: 'Chrome Mobile/131', device: 'Pixel', mobile: true, ip: '10.0.0.2'}

test('ID-33-A bilgisayardan telefonun oturumu kapanır, telefon yeniden giriş ister', async () => {
  const server = new LocalKeycloak()
  const desk = device(server, 'user-1', computer)
  const mobile = device(server, 'user-1', phone)
  await desk.login()
  await mobile.login()

  const page = new ProtectedPage(desk.auth, () => desk.auth.openSessions())
  const sessions = await page.open()
  assert.equal(sessions.length, 2)
  assert.doesNotMatch(JSON.stringify(sessions), /sid-|raw-token|device-/)
  const target = sessions.find(session => session.mobile)
  assert.equal(target.current, false)
  assert.equal(target.os, 'Android')

  await desk.auth.endSession(target)

  assert.equal(server.alive(mobile.sid), false)
  assert.equal(server.alive(desk.sid), true)
  const deletes = server.requests.filter(request => request.method === 'DELETE')
  assert.deepEqual(deletes.map(request => request.url), [`${issuer}/account/sessions/${mobile.sid}`])

  // The phone needs a new sign-in on its next protected action.
  const phonePage = new ProtectedPage(mobile.auth, async () => 'gizli')
  await assert.rejects(phonePage.open(), {message: 'Yeniden giriş gerekli'})
  assert.equal(mobile.auth.state.status, 'expired')
  assert.equal(mobile.auth.state.authenticated, false)

  // The computer keeps its session.
  await desk.auth.authorize()
  assert.equal(desk.auth.state.authenticated, true)
  const left = await desk.auth.openSessions()
  assert.equal(left.length, 1)
  assert.equal(left[0].current, true)

  // The current device is closed with logout, not through the remote list.
  await assert.rejects(desk.auth.endSession(left[0]), {message: 'Bu cihazdan çıkmak için çıkışı kullanın'})
  assert.equal(server.alive(desk.sid), true)
})

test('ID-33-B farklı hesaba ait oturum seçilince o oturum olduğu gibi kalır', async () => {
  const server = new LocalKeycloak()
  const shared = device(server, 'user-1', computer)
  const firstPhone = device(server, 'user-1', phone)
  const other = device(server, 'user-2', computer)
  await shared.login()
  await firstPhone.login()
  await other.login()

  // A session listed for user-1 is selected after the browser switched to user-2.
  const listed = await shared.auth.openSessions()
  const foreign = listed.find(session => session.mobile)
  await shared.auth.logout()
  await shared.login('user-2')
  const before = server.requests.length
  await assert.rejects(shared.auth.endSession(foreign), {message: 'Oturum bu hesaba ait değil'})
  assert.equal(server.requests.slice(before).some(request => request.method === 'DELETE'), false)
  assert.equal(server.alive(firstPhone.sid), true)

  // Another client's list item is not accepted either.
  await assert.rejects(other.auth.endSession(foreign), {message: 'Oturum bulunamadı'})
  await assert.rejects(other.auth.endSession({...foreign}), {message: 'Oturum bulunamadı'})
  assert.equal(server.alive(firstPhone.sid), true)
  assert.equal(server.requests.some(request => request.method === 'DELETE'), false)

  // user-2 sees only its own sessions.
  const own = await other.auth.openSessions()
  assert.equal(own.length, 2)
  assert.equal(own.some(session => session.mobile), false)
})

test('ID-33 Keycloak listesinde artık olmayan oturum için silme isteği gönderilmez', async () => {
  const server = new LocalKeycloak()
  const desk = device(server, 'user-1', computer)
  const mobile = device(server, 'user-1', phone)
  await desk.login()
  await mobile.login()
  const target = (await desk.auth.openSessions()).find(session => session.mobile)
  await mobile.auth.logout()

  await assert.rejects(desk.auth.endSession(target), {message: 'Oturum bulunamadı'})
  assert.equal(server.requests.some(request => request.method === 'DELETE'), false)
  assert.equal(desk.auth.state.authenticated, true)
})

test('ID-33 giriş yapmayan istemci oturum kapatamaz', async () => {
  const server = new LocalKeycloak()
  const guest = device(server, 'user-1', computer)
  await guest.auth.start()
  await assert.rejects(guest.auth.openSessions(), {message: 'Giriş gerekli'})
  await assert.rejects(guest.auth.endSession({}), {message: 'Giriş gerekli'})
  assert.equal(server.requests.length, 0)
})
