import assert from 'node:assert/strict'
import {chmodSync, mkdtempSync, readFileSync, rmSync, statSync} from 'node:fs'
import {createServer as createTcp} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {PersistentDeviceRegistry} from '@atonota/idpass/account/device-registry'
import {KeycloakAdmin, NewDeviceAlerts, SmtpMailer} from '@atonota/idpass/alerts'
import {AlertDeviceForgetting, ForgettingDeviceRegistry, KeycloakDevices, RecognizedDevices} from '@atonota/idpass/devices'

// IP-P06 persistent device registry trial.
// Each test opens its own private file, synthetic Keycloak stand-in and loopback inbox. No real message is sent.
const origin = 'http://127.0.0.1:8080'
const realm = 'idpass-local'
const issuer = `${origin}/realms/${realm}`
const service = 'service-token'
const laptop = 'Mozilla/5.0 (Macintosh) Firefox/140.0'
const phone = 'Mozilla/5.0 (Linux; Android 15; Pixel 9) Chrome/142.0 Mobile'

class LocalKeycloak {
  users = {
    'u-a': {id: 'u-a', email: 'ayse@example.test', emailVerified: true},
    'u-b': {id: 'u-b', email: 'mehmet@example.test', emailVerified: true},
  }
  sessions = new Map()
  events = []
  #tokens = new Map()
  #seq = 0

  signIn(subject, name, agent, ip = '203.0.113.7') {
    const sessionId = 'oturum-' + (++this.#seq)
    this.sessions.set(sessionId, {subject, name, agent, ip})
    this.events.push({
      id: 'olay-' + this.#seq, type: 'LOGIN', userId: subject, ipAddress: ip, time: Date.UTC(2026, 11, 24, 10, this.#seq),
      sessionId, details: {user_agent: agent, code_id: 'kod-' + this.#seq},
    })
    const token = 'at-' + (++this.#seq)
    this.#tokens.set(token, {subject, sessionId})
    return token
  }

  adapter(token) {
    const {subject, sessionId} = this.#tokens.get(token)
    return {
      authServerUrl: origin, realm, clientId: 'idpass-local', authenticated: false,
      async init() { return false },
      async updateToken() { return true },
      async login() {
        this.authenticated = true
        this.token = token
        this.tokenParsed = {iss: issuer, sub: subject, azp: 'idpass-local', sid: sessionId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
      },
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
    }
  }

  fetch = async (url, init = {}) => {
    url = new URL(url)
    const bearer = (init.headers?.authorization ?? init.headers?.Authorization ?? '').replace(/^Bearer /, '')
    const admin = `/admin/realms/${realm}`
    if (url.pathname.startsWith(admin)) {
      if (bearer !== service) return new Response(null, {status: 401})
      if (url.pathname === admin + '/events') {
        const types = url.searchParams.getAll('type'), user = url.searchParams.get('user')
        const first = Number(url.searchParams.get('first') ?? 0), max = Number(url.searchParams.get('max') ?? 100)
        const list = this.events.filter(e => types.includes(e.type) && (user === null || e.userId === user)).reverse()
        return Response.json(list.slice(first, first + max))
      }
      const user = url.pathname.match(/\/users\/([^/]+)$/)
      if (user && this.users[user[1]]) return Response.json(this.users[user[1]])
      return new Response(null, {status: 404})
    }
    const caller = this.#tokens.get(bearer)
    if (!caller || !this.sessions.has(caller.sessionId)) return new Response(null, {status: 401})
    if (url.pathname === `/realms/${realm}/protocol/openid-connect/userinfo`) return Response.json({sub: caller.subject})
    if (init.method === 'GET' && url.pathname === `/realms/${realm}/account/sessions/devices`) {
      const devices = new Map()
      for (const [id, s] of this.sessions) {
        if (s.subject !== caller.subject) continue
        if (!devices.has(s.name)) devices.set(s.name, {id: 'cihaz-' + s.name, browser: s.name, os: 'Test', lastAccess: 1, sessions: []})
        devices.get(s.name).sessions.push({id, current: id === caller.sessionId})
      }
      return Response.json([...devices.values()])
    }
    const match = url.pathname.match(/^\/realms\/[^/]+\/account\/sessions\/([^/]+)$/)
    if (init.method === 'DELETE' && match) {
      if (this.sessions.get(match[1])?.subject !== caller.subject) return new Response(null, {status: 404})
      this.sessions.delete(match[1])
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

async function trial() {
  const folder = mkdtempSync(join(tmpdir(), 'idpass-p301-'))
  const dbPath = join(folder, 'devices.sqlite')
  const inbox = []
  const smtp = createTcp(socket => {
    socket.setEncoding('utf8')
    let data = false, buffer = ''
    socket.write('220 local inbox\r\n')
    socket.on('data', chunk => {
      buffer += chunk
      if (data) {
        const end = buffer.indexOf('\r\n.\r\n')
        if (end < 0) return
        inbox.push(buffer.slice(0, end))
        buffer = buffer.slice(end + 5)
        data = false
        socket.write('250 stored\r\n')
      }
      let index
      while (!data && (index = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, index)
        buffer = buffer.slice(index + 2)
        if (line === 'DATA') { data = true; socket.write('354 go\r\n') }
        else if (line === 'QUIT') socket.end('221 bye\r\n')
        else socket.write('250 ok\r\n')
      }
    })
  })
  await new Promise(ok => smtp.listen(0, '127.0.0.1', ok))
  const keycloak = new LocalKeycloak()
  const open = new Set()

  // Opens a fresh alert server process on the same persistent file.
  const startServer = ({wrap = false, path = dbPath} = {}) => {
    const store = new PersistentDeviceRegistry(path)
    open.add(store)
    const registry = wrap ? new ForgettingDeviceRegistry(store) : store
    const admin = new KeycloakAdmin({url: origin, realm, token: async () => service, fetch: keycloak.fetch})
    const mailer = new SmtpMailer({host: '127.0.0.1', port: smtp.address().port, from: 'no-reply@idpass.local'})
    const alerts = new NewDeviceAlerts({keycloak: admin, mailer, registry})
    const forgetting = new AlertDeviceForgetting({keycloak: admin, registry})
    const screen = async token => {
      const adapter = keycloak.adapter(token)
      const auth = new Idpass(adapter, {returnTo: 'http://127.0.0.1:5173/'})
      await auth.login()
      return new RecognizedDevices(auth, new KeycloakDevices(adapter, {fetch: keycloak.fetch}), {
        alerts: {forget: sessions => forgetting.forget(adapter.token, sessions)},
      })
    }
    return {
      store, alerts, forgetting, screen,
      stop() {
        open.delete(store)
        store.close()
      },
    }
  }

  const mail = raw => {
    const [head, body] = raw.split('\r\n\r\n')
    return {to: head.match(/^To: <([^>]+)>$/m)[1], text: Buffer.from(body.replace(/\r\n/g, ''), 'base64').toString('utf8')}
  }

  return {
    folder, dbPath, keycloak, startServer, inbox,
    mails: () => inbox.map(mail),
    close: async () => {
      for (const store of open) store.close()
      open.clear()
      await new Promise(ok => smtp.close(ok))
      rmSync(folder, {recursive: true, force: true})
    },
  }
}

test('ID-P301-C süreç yeniden açılınca tanınan telefon sessiz kalır, unutulup yeniden girince uyarı hesap sahibine ulaşır', async () => {
  const box = await trial()
  try {
    const first = box.startServer()
    const desk = box.keycloak.signIn('u-a', 'laptop', laptop)
    box.keycloak.signIn('u-a', 'telefon', phone, '198.51.100.23')
    assert.deepEqual((await first.alerts.poll()).map(r => r.result), ['first-device', 'alerted'])
    assert.equal(box.inbox.length, 1)
    first.stop()

    // Process restarts: the previously learned phone must still be recognized without re-sending old alerts.
    const second = box.startServer({wrap: true})
    box.keycloak.signIn('u-a', 'telefon', phone, '198.51.100.23')
    assert.deepEqual((await second.alerts.poll()).map(r => r.result), ['duplicate', 'duplicate', 'known'])
    assert.equal(box.inbox.length, 1)

    // The owner forgets the phone, then the server restarts before the phone signs in again.
    const devices = await second.screen(desk)
    await devices.load()
    await devices.forget('cihaz-telefon')
    assert.deepEqual(devices.state.devices.map(d => d.id), ['cihaz-laptop'])
    second.stop()

    const third = box.startServer()
    box.keycloak.signIn('u-a', 'telefon', phone, '198.51.100.23')
    assert.deepEqual((await third.alerts.poll()).map(r => r.result), ['duplicate', 'duplicate', 'duplicate', 'alerted'])
    const mails = box.mails()
    assert.deepEqual(mails.map(m => m.to), ['ayse@example.test', 'ayse@example.test'])
    assert.match(mails[1].text, /Android 15; Pixel 9/)
    assert.match(mails[1].text, /IP adresi: 198\.51\.100\.x/)
    for (const secret of ['198.51.100.23', 'oturum-', 'at-', service]) assert.ok(!box.inbox[1].includes(secret))
    third.stop()

    // Once alerted again, the phone is persisted as known across one more restart.
    const fourth = box.startServer()
    box.keycloak.signIn('u-a', 'telefon', phone, '198.51.100.23')
    assert.equal((await fourth.alerts.poll()).at(-1).result, 'known')
    assert.equal(box.inbox.length, 2)
    fourth.stop()
  } finally {
    await box.close()
  }
})

test('ID-P301-D yeniden açılışta ve unutmada başka hesaba cihaz ayrıntısı gitmez ve kayıt ham veri tutmaz', async () => {
  const box = await trial()
  try {
    const first = box.startServer()
    const desk = box.keycloak.signIn('u-a', 'laptop', laptop)
    box.keycloak.signIn('u-a', 'telefon', phone, '198.51.100.23')
    const other = box.keycloak.signIn('u-b', 'laptop', laptop, '192.0.2.10')
    box.keycloak.signIn('u-b', 'telefon', phone, '198.51.100.23')
    await first.alerts.poll()
    assert.deepEqual(box.mails().map(m => m.to), ['ayse@example.test', 'mehmet@example.test'])

    const ofB = [...box.keycloak.sessions].filter(([, s]) => s.subject === 'u-b').map(([id]) => id)
    assert.equal(await first.forgetting.forget(desk, ofB), 0)
    await assert.rejects(first.forgetting.forget('sahte', ofB), {code: 'FORBIDDEN'})
    await assert.rejects(first.forgetting.forget(other, 'oturum-1'), TypeError)

    const devices = await first.screen(desk)
    await devices.load()
    await devices.forget('cihaz-telefon')
    first.stop()

    // Restart after Account A forgot its phone. Account B's identical phone stays known and silent.
    const second = box.startServer()
    box.keycloak.signIn('u-a', 'telefon', phone, '198.51.100.23')
    box.keycloak.signIn('u-b', 'telefon', phone, '198.51.100.23')
    assert.deepEqual((await second.alerts.poll()).slice(-2).map(r => r.result), ['alerted', 'known'])
    second.stop()

    const mails = box.mails()
    assert.deepEqual(mails.map(m => m.to), ['ayse@example.test', 'mehmet@example.test', 'ayse@example.test'])
    assert.equal(mails.filter(m => m.to === 'mehmet@example.test').length, 1)
    assert.ok(box.inbox.every(raw => !raw.includes('u-a') && !raw.includes('u-b')))

    // A single remembered device that is forgotten still keeps account device history across restart.
    const solo = new PersistentDeviceRegistry({path: box.dbPath})
    await solo.remember('tek-hesap', 'tek-cihaz')
    await solo.forget('tek-hesap', 'tek-cihaz')
    solo.close()
    await assert.rejects(solo.hasDevices('tek-hesap'), /Cihaz kaydı kapalı/)
    const reopened = new PersistentDeviceRegistry({path: box.dbPath})
    assert.equal(await reopened.hasDevices('tek-hesap'), true)
    assert.equal(await reopened.knows('tek-hesap', 'tek-cihaz'), false)
    reopened.close()

    // The persistent database file is private (0600) and stores only hashed bindings, never raw identifiers.
    assert.equal(statSync(box.dbPath).mode & 0o077, 0)
    const rawDisk = readFileSync(box.dbPath, 'latin1')
    for (const secret of ['u-a', 'u-b', 'tek-hesap', 'tek-cihaz', 'ayse', 'mehmet', 'Pixel 9', '198.51.100.23', 'oturum-', 'olay-', 'at-', 'idpass-local']) {
      assert.ok(!rawDisk.includes(secret), `diskte ham veri bulunmamalı: ${secret}`)
    }

    // Memory-only, malformed or world-readable database paths are refused.
    for (const bad of ['', '   ', ':memory:', 'file::memory:', null, {}]) {
      assert.throws(() => new PersistentDeviceRegistry(bad), TypeError)
    }
    chmodSync(box.dbPath, 0o644)
    try {
      assert.throws(() => new PersistentDeviceRegistry(box.dbPath), /yalnızca sunucu hesabına/)
    } finally {
      chmodSync(box.dbPath, 0o600)
    }
  } finally {
    await box.close()
  }
})

test('ID-P301-E iki sunucu aynı cihazın son durumunu görür', async t => {
  const folder = mkdtempSync(join(tmpdir(), 'idpass-p301-shared-'))
  const path = join(folder, 'registry.sqlite')
  const stores = []
  t.after(() => {
    for (const store of stores) store.close()
    rmSync(folder, {recursive: true, force: true})
  })
  stores.push(new PersistentDeviceRegistry(path))
  stores.push(new PersistentDeviceRegistry(path))
  const [first, second] = stores.map(store => new ForgettingDeviceRegistry(store))
  await first.remember('account-a', 'phone')
  assert.equal(await second.knows('account-a', 'phone'), true)
  await first.forget('account-a', 'phone')
  assert.equal(await second.knows('account-a', 'phone'), false)
  await second.remember('account-a', 'phone')
  assert.equal(await first.knows('account-a', 'phone'), true)
  assert.equal(await first.knows('account-b', 'phone'), false)
})
