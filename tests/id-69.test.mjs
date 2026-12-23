import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'

const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak. The email state lives only on the server.
// A refresh (updateToken) builds a new token from the server's user record.
class LocalKeycloak {
  users = new Map()
  reads = 0

  add(email) {
    const user = {id: 'u' + (this.users.size + 1), email, emailVerified: false}
    this.users.set(user.id, user)
    return user
  }

  // The user opens the link from the mail, maybe in another tab.
  verify(user) { this.users.get(user.id).emailVerified = true }

  adapter(user) {
    const server = this
    const issue = client => {
      const current = server.users.get(user.id)
      Object.assign(client, claims(current.id, current.emailVerified))
    }
    return {
      authenticated: false,
      init: async () => false,
      async login() { this.authenticated = true; issue(this) },
      async updateToken(minValidity) {
        assert.equal(minValidity, -1, 'the check must ask the server, not reuse the token')
        server.reads++
        issue(this)
        return true
      },
      logout: async () => {},
    }
  }
}

// A browser tab that can be hidden and shown again.
class Tab extends EventTarget {
  visibilityState = 'visible'
  leave() { this.visibilityState = 'hidden'; this.dispatchEvent(new Event('visibilitychange')) }
  back() { this.visibilityState = 'visible'; this.dispatchEvent(new Event('visibilitychange')) }
}

const settle = () => new Promise(resolve => setImmediate(resolve))

// Each example gets its own server, tab and client.
async function trial() {
  const keycloak = new LocalKeycloak()
  const user = keycloak.add('ornek@example.test')
  const tab = new Tab()
  const app = new Idpass(keycloak.adapter(user), {returnTo, document: tab})
  const seen = []
  app.subscribe(state => seen.push(state.status))
  await app.login()
  assert.deepEqual(app.state, {status: 'unverified', authenticated: false})
  assert.equal(app.identity, null)
  return {keycloak, user, tab, app, seen}
}

test('ID-69-A onaylanmış örnek adres bekleme ekranını sonlandırır', async () => {
  const {keycloak, user, tab, app, seen} = await trial()
  tab.leave()
  keycloak.verify(user)
  tab.back()
  await settle()
  assert.equal(keycloak.reads, 1)
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.equal(app.identity.subject, user.id)
  assert.equal(seen.includes('unverified'), true)
  assert.equal(seen.at(-1), 'authenticated')
  await app.authorize()
  app.close()
})

test('ID-69-A onay düğmesi de durumu sunucudan okur', async () => {
  const {keycloak, user, app} = await trial()
  keycloak.verify(user)
  assert.deepEqual(await app.checkEmail(), {status: 'authenticated', authenticated: true})
  assert.equal(keycloak.reads, 1)
  await assert.rejects(app.checkEmail(), /beklenmiyor/)
  app.close()
})

test('ID-69-B yalnız sekmeye geri dönme doğrulanmadan girişi tamamlamaz', async () => {
  const {keycloak, tab, app, seen} = await trial()
  tab.leave()
  await settle()
  assert.equal(keycloak.reads, 0, 'hiding the tab does not ask the server')
  tab.back()
  await settle()
  assert.equal(keycloak.reads, 1, 'returning to the tab asks the server')
  assert.deepEqual(app.state, {status: 'unverified', authenticated: false})
  assert.equal(app.identity, null)
  assert.equal(app.ticket(), undefined)
  assert.equal(seen.includes('authenticated'), false)
  await assert.rejects(app.authorize(), /Giriş gerekli/)
  assert.deepEqual(await app.checkEmail(), {status: 'unverified', authenticated: false})
  app.close()
  tab.back()
  await settle()
  assert.equal(keycloak.reads, 2, 'a closed client stops watching the tab')
})

test('ID-69-B sunucuya ulaşılamazsa bekleme durumu korunur', async () => {
  const {keycloak, app} = await trial()
  const adapter = keycloak.adapter({id: 'u1'})
  adapter.updateToken = async () => { throw new Error('network') }
  const offline = new Idpass(Object.assign(adapter, {authenticated: true, ...claims('u1', false)}), {returnTo})
  await offline.start()
  await assert.rejects(offline.checkEmail(), /E-posta durumu okunamadı/)
  assert.deepEqual(offline.state, {status: 'unverified', authenticated: false})
  app.close()
})
