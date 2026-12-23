import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '@atonota/idpass'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'

// Local stand-in for keycloak-js 26. No real social account is used.
// When the person cancels at the external provider, Keycloak returns
// error=access_denied and keycloak-js rejects init() with that error object.
function localProvider({callback}) {
  const calls = {login: [], register: [], cleared: 0}
  const provider = {
    ...claims('person-107'),
    authenticated: false,
    tokenParsed: undefined,
    init: async () => {
      if (callback?.error) throw {error: callback.error, error_description: 'provider-private'}
      return false
    },
    login: async options => {
      calls.login.push(options)
      provider.authenticated = true
      provider.tokenParsed = claims('person-107').tokenParsed
    },
    register: async options => { calls.register.push(options) },
    updateToken: async () => true,
    clearToken: () => {
      calls.cleared++
      provider.authenticated = false
      provider.tokenParsed = undefined
    },
  }
  return {provider, calls}
}

test('ID-107-A sağlayıcı ekranında vazgeçme', async () => {
  // Separate sandbox: its own provider, its own client.
  const {provider, calls} = localProvider({callback: {error: 'access_denied'}})
  const app = new Idpass(provider, {returnTo})
  const seen = []
  app.subscribe(state => seen.push(state.status))

  const state = await app.start()
  assert.equal(state.status, 'cancelled')
  assert.equal(state.authenticated, false)
  assert.deepEqual(state.options, ['login', 'register', 'resetPassword'])
  assert.ok(!seen.includes('error'))
  assert.ok(!JSON.stringify(state).includes('provider-private'))

  // Options follow the client's settings.
  const closed = localProvider({callback: {error: 'access_denied'}})
  const limited = new Idpass(closed.provider, {returnTo, registration: false, resetPassword: false})
  assert.deepEqual((await limited.start()).options, ['login'])

  // The person picks another way in.
  await app.login()
  assert.equal(calls.login.length, 1)
  assert.equal(calls.login[0].redirectUri, returnTo)
  assert.equal(app.state.authenticated, true)
  assert.equal(app.state.options, undefined)
  assert.equal(app.identity.subject, 'person-107')
})

test('ID-107-A vazgeçme giriş çağrısından dönerse de seçenekler görünür', async () => {
  const {provider} = localProvider({})
  provider.login = async () => { throw {error: 'access_denied'} }
  const app = new Idpass(provider, {returnTo})
  await assert.rejects(app.login(), {message: 'Giriş iptal edildi'})
  const state = app.state
  assert.equal(state.status, 'cancelled')
  assert.deepEqual(state.options, ['login', 'register', 'resetPassword'])
})

test('ID-107-B iptalden sonra eski dönüş', async () => {
  // Separate sandbox: nothing is shared with ID-107-A.
  const {provider, calls} = localProvider({callback: {error: 'access_denied'}})
  const app = new Idpass(provider, {returnTo})
  let loaded = 0
  const page = new ProtectedPage(app, async () => { loaded++; return 'gizli' })

  assert.equal((await app.start()).status, 'cancelled')
  assert.ok(calls.cleared >= 1)

  // An old return arrives after the cancel and leaves valid tokens in the adapter.
  provider.authenticated = true
  provider.tokenParsed = claims('person-107').tokenParsed

  await assert.rejects(app.authorize(), {message: 'Giriş gerekli'})
  await assert.rejects(app.refresh(), {message: 'Giriş gerekli'})
  assert.equal(await page.open(), null)

  assert.equal(app.state.status, 'cancelled')
  assert.equal(app.state.authenticated, false)
  assert.equal(app.ticket(), undefined)
  assert.equal(app.identity, null)
  assert.equal(loaded, 0)
  // The client never starts a login by itself after the cancel.
  assert.equal(calls.login.length, 0)
})

test('ID-107 başka başlatma hatası iptal sayılmaz', async () => {
  const {provider} = localProvider({callback: {error: 'server_error'}})
  const app = new Idpass(provider, {returnTo})
  assert.equal((await app.start()).status, 'error')
  assert.equal(app.state.authenticated, false)
  assert.equal(app.state.status, 'error')
})

test('Eski girişin iptali yeni oturumu silmez', async () => {
  const {provider, calls} = localProvider({})
  const pending = Promise.withResolvers()
  const started = Promise.withResolvers()
  provider.init = () => { started.resolve(); return pending.promise }
  const first = new Idpass(provider, {returnTo})
  const result = first.start()
  await started.promise
  const next = new Idpass(provider, {returnTo})
  const before = calls.cleared
  pending.reject({error: 'access_denied'})
  await result
  assert.equal(calls.cleared, before)
  next.close()
})
