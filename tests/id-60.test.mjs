// ID-60: the client recovers after a connection loss.
// Each example has its own test space: its own fake Keycloak session store, network and client.
// The fake adapter refreshes only through the fake server, like keycloak-js updateToken(-1).
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, AuthView} from '../headless.mjs'
import {claims} from './provider.mjs'

function space(subject) {
  const network = new EventTarget()
  const server = {online: true, sessions: new Set(), refreshes: 0}
  const adapter = {
    init: async () => false,
    login: async options => {
      assert.ok(!('password' in options) && !('username' in options))
      server.sessions.add(subject)
      Object.assign(adapter, claims(subject))
      adapter.authenticated = true
      adapter.token = 'access-' + server.sessions.size
    },
    updateToken: async minValidity => {
      assert.equal(minValidity, -1)
      server.refreshes++
      if (!server.online) throw new Error('network')
      if (!server.sessions.has(subject)) throw {error: 'invalid_grant'}
      Object.assign(adapter, claims(subject))
      return true
    },
    clearToken: () => {
      adapter.authenticated = false
      adapter.token = undefined
      adapter.tokenParsed = undefined
    },
  }
  const app = new Idpass(adapter, {returnTo: 'http://localhost:5173/', network, locale: 'tr'})
  const seen = []
  app.subscribe(state => seen.push(state.status))
  const drop = () => { server.online = false; network.dispatchEvent(new Event('offline')) }
  const restore = () => { server.online = true; network.dispatchEvent(new Event('online')) }
  const settled = async () => { while (app.state.status === 'reconnecting') await new Promise(r => setImmediate(r)) }
  return {adapter, app, server, network, seen, drop, restore, settled}
}

test('ID-60-A kısa süreli ağ kaybı: doğrulanan kullanıcı oturumuna döner', async () => {
  const {app, server, seen, drop, restore, settled} = space('kullanici-60a')
  await app.login()
  assert.equal(app.state.status, 'authenticated')
  const before = app.ticket()

  drop()
  assert.equal(app.state.status, 'offline')
  assert.equal(app.state.authenticated, false)
  assert.equal(app.ticket(), undefined)
  assert.equal(app.identity, null)
  assert.match(app.notice, /bağlantısı kesildi/)
  assert.deepEqual([...app.actions], ['logout'])
  // Protected work waits. A failed refresh during the outage must not end the session.
  await assert.rejects(app.authorize(), {message: 'Bağlantı bekleniyor'})
  assert.equal(server.refreshes, 0)
  assert.equal(app.state.status, 'offline')

  restore()
  assert.equal(app.state.status, 'reconnecting')
  await settled()

  assert.equal(server.refreshes, 1)
  assert.equal(app.state.status, 'authenticated')
  assert.equal(app.identity.subject, 'kullanici-60a')
  assert.equal(app.identity.issuer, 'http://localhost:8080/realms/idpass-local')
  assert.notEqual(app.ticket(), undefined)
  assert.notEqual(app.ticket(), before)
  assert.deepEqual(seen.slice(-3), ['offline', 'reconnecting', 'authenticated'])
  await app.authorize()
  assert.equal(app.state.status, 'authenticated')
  app.close()
})

test('ID-60-B kesintide iptal edilen oturum: eski yetki geri gelmez', async () => {
  const {adapter, app, server, drop, restore, settled} = space('kullanici-60b')
  await app.login()
  const before = app.ticket()

  drop()
  assert.equal(app.state.status, 'offline')
  // An administrator ends the session in Keycloak while this device is offline.
  server.sessions.delete('kullanici-60b')
  restore()
  await settled()

  assert.equal(server.refreshes, 1)
  assert.equal(app.state.status, 'expired')
  assert.equal(app.state.reason, 'session-expired')
  assert.equal(app.state.relogin, true)
  assert.equal(app.state.authenticated, false)
  assert.equal(app.identity, null)
  assert.equal(app.ticket(), undefined)
  assert.equal(app.isCurrent(before), false)
  assert.equal(adapter.authenticated, false)
  assert.equal(adapter.token, undefined)
  await assert.rejects(app.authorize(), {message: 'Yeniden giriş gerekli'})
  assert.equal(app.state.authenticated, false)
  app.close()
})

test('Kesintide gelen çıkış bildirimi bağlantı dönünce uygulanır', async () => {
  const {adapter, app, server, drop, restore, settled} = space('kullanici-60c')
  await app.login()
  drop()
  adapter.onAuthLogout()
  assert.equal(app.state.status, 'offline')
  restore()
  await settled()
  assert.equal(server.refreshes, 0)
  assert.equal(app.state.status, 'guest')
  assert.equal(app.state.reason, 'signed-out')
  assert.equal(adapter.authenticated, false)
  app.close()
})

test('Kesinti durumu görünüme ayrı durum olarak geçer ve kapatınca dinleyici kalkar', async () => {
  const {app, server, network, drop} = space('kullanici-60d')
  await app.login()
  const view = new AuthView(app)
  drop()
  assert.equal(view.model.state.status, 'offline')
  app.close()
  server.online = true
  network.dispatchEvent(new Event('online'))
  assert.equal(server.refreshes, 0)
  assert.equal(app.state.status, 'closed')
})

test('Giriş yapılmamışken kesinti biter ve misafir durumu geri gelir', async () => {
  const {app, server, drop, restore} = space('kullanici-60e')
  await app.start()
  assert.equal(app.state.status, 'guest')
  drop()
  assert.equal(app.state.status, 'offline')
  restore()
  assert.equal(app.state.status, 'guest')
  assert.equal(server.refreshes, 0)
  app.close()
})

test('Geçersiz ağ kaynağı reddedilir', () => {
  assert.throws(() => new Idpass({}, {returnTo: 'http://localhost:5173/', network: {}}), {message: 'Geçersiz ağ kaynağı'})
})

test('Bağlantı yokken geçersizleşen oturum tekrar açılamaz', async () => {
  const {app, adapter, drop, restore, settled} = space('member')
  await app.login()
  drop()
  adapter.onAuthRefreshError()
  restore()
  await settled()
  assert.equal(app.state.status, 'expired')
  assert.equal(adapter.authenticated, false)
})

test('Geciken yenileme ortak çıkışı geri alamaz', async () => {
  const {app, adapter, drop, restore} = space('member')
  await app.login()
  const issuer = adapter.tokenParsed.iss
  assert.equal(app.receiveLogout({issuer, subject: 'member', sessionId: 'other'}), false)
  const gate = Promise.withResolvers()
  adapter.updateToken = async () => {
    await gate.promise
    Object.assign(adapter, claims('member'), {authenticated: true, token: 'late'})
    return true
  }
  drop()
  restore()
  assert.equal(app.state.status, 'reconnecting')
  assert.equal(app.receiveLogout({issuer, subject: 'member'}), true)
  gate.resolve()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(app.state.status, 'guest')
  assert.equal(adapter.authenticated, false)
})
