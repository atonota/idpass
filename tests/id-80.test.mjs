import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const origin = 'http://localhost:8080'
const realmName = 'idpass-local'
const issuer = `${origin}/realms/${realmName}`
const returnTo = 'http://localhost:5173/'

// A stand-in authenticator app: the code depends only on the device secret.
const codeFor = secret => String([...secret].reduce((sum, ch) => (sum * 31 + ch.charCodeAt(0)) % 1_000_000, 7)).padStart(6, '0')

// Stands in for one Keycloak 26 realm: OTP credentials, the CONFIGURE_TOTP page and the Account REST API.
// Every test builds its own realm, so the examples never share state.
class TestRealm {
  credentials = []
  requests = []
  token = null
  #seq = 0

  addDevice(secret, label) {
    const id = `otp-${++this.#seq}`
    this.credentials.push({id, secret, label})
    return id
  }

  // Keycloak's login page: password is checked by Keycloak (not modeled), then the OTP code.
  signIn(code) {
    if (!this.credentials.some(cred => codeFor(cred.secret) === code)) return false
    this.token = `access-${++this.#seq}`
    return true
  }

  // Keycloak's authenticator setup page saves the device only after a valid first code.
  configure(secret, code, label) {
    if (codeFor(secret) !== code) return 'error'
    this.addDevice(secret, label)
    return 'success'
  }

  fetch = async (url, {method, headers}) => {
    const target = new URL(url)
    this.requests.push({method, path: target.pathname})
    const reply = (status, body) => ({ok: status < 300, status, json: async () => body})
    if (!this.token || headers.Authorization !== `Bearer ${this.token}`) return reply(401)
    const base = `/realms/${realmName}/account/credentials`
    if (method === 'GET' && target.pathname === base) {
      return reply(200, [{type: 'password', userCredentialMetadatas: [{credential: {id: 'pw-1', type: 'password'}}]},
        {type: 'otp', userCredentialMetadatas: this.credentials.map(({id, label}) => ({credential: {id, type: 'otp', userLabel: label}}))}])
    }
    if (method === 'DELETE' && target.pathname.startsWith(base + '/')) {
      const id = decodeURIComponent(target.pathname.slice(base.length + 1))
      const before = this.credentials.length
      this.credentials = this.credentials.filter(cred => cred.id !== id)
      return reply(before === this.credentials.length ? 404 : 204)
    }
    return reply(404)
  }
}

class MemoryStorage {
  #items = new Map()
  getItem(key) { return this.#items.has(key) ? this.#items.get(key) : null }
  setItem(key, value) { this.#items.set(key, String(value)) }
  removeItem(key) { this.#items.delete(key) }
}

// One browser page load with its own keycloak-js adapter. `returned` replays the redirect back from Keycloak.
function openPage(realm, storage, {returned, code} = {}) {
  const calls = []
  const adapter = {
    authServerUrl: origin, realm: realmName, clientId: 'idpass-local', authenticated: false,
    grant() {
      this.authenticated = true
      this.token = realm.token
      this.tokenParsed = {iss: issuer, sub: 'user-80', azp: 'idpass-local', exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    },
    async init() {
      if (realm.token) this.grant()
      if (returned) this.onActionUpdate?.(returned, 'CONFIGURE_TOTP')
      return this.authenticated
    },
    async login(options) {
      calls.push(options)
      if (options.action) return
      if (!realm.signIn(code)) throw new Error('invalid-otp')
      this.grant()
    },
    async updateToken() { this.token = realm.token },
    clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
  }
  const auth = new Idpass(adapter, {returnTo, fetch: realm.fetch, storage})
  return {auth, calls}
}

// Signed in with the old phone, then the user starts the change and is sent to Keycloak.
async function startChange(realm, storage, oldId, oldSecret) {
  const {auth, calls} = openPage(realm, storage, {code: codeFor(oldSecret)})
  await auth.start()
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  await auth.changeAuthenticator(oldId)
  assert.deepEqual(calls.at(-1), {redirectUri: returnTo, action: 'CONFIGURE_TOTP'})
  assert.equal(realm.credentials.some(cred => cred.id === oldId), true, 'old link stays until the new device is verified')
  auth.close()
}

test('ID-80-A yeni cihazdan doğru kod: eski bağ kalkar ve yeni cihazla giriş yapılır', async () => {
  const realm = new TestRealm(), storage = new MemoryStorage()
  const oldId = realm.addDevice('old-phone-secret', 'Eski telefon')
  await startChange(realm, storage, oldId, 'old-phone-secret')

  const status = realm.configure('new-phone-secret', codeFor('new-phone-secret'), 'Yeni telefon')
  assert.equal(status, 'success')
  const back = openPage(realm, storage, {returned: status})
  assert.equal(await back.auth.completeAuthenticatorChange(), 'replaced')
  assert.deepEqual(realm.credentials.map(cred => cred.label), ['Yeni telefon'])
  assert.equal(storage.getItem('idpass:authenticator-change'), null)
  assert.equal(back.auth.state.authenticated, true)
  back.auth.close()

  realm.token = null
  const fresh = openPage(realm, new MemoryStorage(), {code: codeFor('new-phone-secret')})
  await fresh.auth.start()
  await fresh.auth.login()
  assert.equal(fresh.auth.state.authenticated, true)
  assert.deepEqual(fresh.auth.identity, {issuer, subject: 'user-80'})

  realm.token = null
  const stale = openPage(realm, new MemoryStorage(), {code: codeFor('old-phone-secret')})
  await stale.auth.start()
  await assert.rejects(stale.auth.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.equal(JSON.stringify(realm.requests).includes('access-'), false, 'no token in recorded requests')
})

test('ID-80-B yanlış kurulum kodu: eski doğrulayıcı kullanılabilir kalır', async () => {
  const realm = new TestRealm(), storage = new MemoryStorage()
  const oldId = realm.addDevice('old-phone-secret', 'Eski telefon')
  await startChange(realm, storage, oldId, 'old-phone-secret')

  const status = realm.configure('new-phone-secret', '000000', 'Yeni telefon')
  assert.equal(status, 'error')
  const back = openPage(realm, storage, {returned: status})
  assert.equal(await back.auth.completeAuthenticatorChange(), 'kept')
  assert.deepEqual(realm.credentials.map(cred => cred.id), [oldId])
  assert.equal(realm.requests.some(request => request.method === 'DELETE'), false)
  assert.equal(storage.getItem('idpass:authenticator-change'), null)
  back.auth.close()

  realm.token = null
  const again = openPage(realm, new MemoryStorage(), {code: codeFor('old-phone-secret')})
  await again.auth.start()
  await again.auth.login()
  assert.equal(again.auth.state.authenticated, true)
})

test('Değişiklik başlatılmadan tamamlama hiçbir bağı silmez', async () => {
  const realm = new TestRealm()
  realm.addDevice('old-phone-secret', 'Eski telefon')
  realm.signIn(codeFor('old-phone-secret'))
  const page = openPage(realm, new MemoryStorage(), {returned: 'success'})
  assert.equal(await page.auth.completeAuthenticatorChange(), 'none')
  assert.equal(realm.requests.length, 0)
})

test('Hesapta olmayan doğrulayıcı için değişiklik başlamaz', async () => {
  const realm = new TestRealm(), storage = new MemoryStorage()
  realm.addDevice('old-phone-secret', 'Eski telefon')
  const {auth, calls} = openPage(realm, storage, {code: codeFor('old-phone-secret')})
  await auth.start()
  await auth.login()
  await assert.rejects(auth.changeAuthenticator('otp-unknown'), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.equal(calls.some(call => call.action), false)
  assert.equal(storage.getItem('idpass:authenticator-change'), null)
  await assert.rejects(openPage(realm, storage).auth.changeAuthenticator('otp-1'), {message: 'Giriş gerekli'})
})
