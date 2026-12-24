import assert from 'node:assert/strict'
import test from 'node:test'
import {createHash, createHmac, randomBytes} from 'node:crypto'
import {Idpass} from '@atonota/idpass'

// IP-B44: the person lost the phone with the authenticator app. They sign in on a new phone
// with a recovery code, link a new authenticator app and drop the old one.
const origin = 'http://localhost:8080'
const realmName = 'idpass-local'
const issuer = `${origin}/realms/${realmName}`
const returnTo = 'http://localhost:5173/'
const hash = value => createHash('sha256').update(value).digest('hex')

// RFC 6238 code (SHA-1, 6 digits, 30 seconds). Only the test authenticator apps use it.
function totp(secret, time) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 30)))
  const digest = createHmac('sha1', secret).update(counter).digest()
  const offset = digest[digest.length - 1] & 0xf
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

class TestAuthenticatorApp {
  #secret
  scan(secret) { this.#secret = secret }
  code(time) { return totp(this.#secret, time) }
}

// Stands in for one isolated Keycloak 26 realm with a single test user. It models the browser flow
// (password, then OTP or a recovery code), the CONFIGURE_TOTP page and the Account REST API.
// Recovery codes are stored as hashes and removed when used, like RecoveryAuthnCodesCredentialProvider.
class TestRealm {
  now = 1_800_000_000
  password = 'deneme-parolasi'
  otp = []
  recovery = []
  tokens = new Set()
  requests = []
  page = null
  #seq = 0

  link(secret, label) {
    const id = `otp-${++this.#seq}`
    this.otp.push({id, secret, label})
    return id
  }

  issueRecoveryCodes() {
    const codes = Array.from({length: 12}, () => randomBytes(6).toString('hex').toUpperCase())
    this.recovery = codes.map(hash)
    return codes
  }

  signIn({password, otp, recoveryCode}) {
    if (password !== this.password) return null
    const byApp = typeof otp === 'string' && this.otp.some(cred => totp(cred.secret, this.now) === otp)
    let byCode = false
    if (!byApp && typeof recoveryCode === 'string' && this.recovery.length) {
      const index = this.recovery.indexOf(hash(recoveryCode))
      if (index !== -1) {
        this.recovery.splice(index, 1)
        byCode = true
      }
    }
    if (!byApp && !byCode) return null
    const token = `access-${++this.#seq}`
    this.tokens.add(token)
    return token
  }

  // Keycloak's setup page keeps the new app only after a valid first code.
  openSetup(done) {
    const secret = randomBytes(20)
    this.page = {
      secret,
      submit: (code, label) => {
        if (totp(secret, this.now) !== code) return 'error'
        this.link(secret, label)
        this.page = null
        done('success')
        return 'success'
      },
    }
  }

  fetch = async (url, {method, headers}) => {
    const target = new URL(url)
    this.requests.push({method, path: target.pathname, auth: headers.Authorization})
    const reply = (status, body) => ({ok: status < 300, status, json: async () => body})
    const token = headers.Authorization?.replace(/^Bearer /, '')
    if (!this.tokens.has(token)) return reply(401)
    const base = `/realms/${realmName}/account/credentials`
    if (method === 'GET' && target.pathname === base) {
      return reply(200, [
        {type: 'password', userCredentialMetadatas: [{credential: {id: 'pw-1', type: 'password'}}]},
        {type: 'otp', userCredentialMetadatas: this.otp.map(({id, label}) => ({credential: {id, type: 'otp', userLabel: label}}))},
      ])
    }
    if (method === 'DELETE' && target.pathname.startsWith(base + '/')) {
      const id = decodeURIComponent(target.pathname.slice(base.length + 1))
      const before = this.otp.length
      this.otp = this.otp.filter(cred => cred.id !== id)
      return reply(before === this.otp.length ? 404 : 204)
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

// One page load on a device, with its own keycloak-js stand-in. `session` is the Keycloak session
// cookie of that device, `returned` replays the redirect back from the setup page.
function openPage(realm, device, {typed, returned} = {}) {
  const calls = []
  const adapter = {
    authServerUrl: origin, realm: realmName, clientId: 'idpass-local', authenticated: false,
    grant(token) {
      device.session = token
      this.authenticated = true
      this.token = token
      this.tokenParsed = {iss: issuer, sub: 'user-p256', azp: 'idpass-local', exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    },
    async init() {
      if (device.session && realm.tokens.has(device.session)) this.grant(device.session)
      if (returned) this.onActionUpdate?.(returned, 'CONFIGURE_TOTP')
      return this.authenticated
    },
    async login(options) {
      calls.push(options)
      if (options.action === 'CONFIGURE_TOTP') return realm.openSetup(() => {})
      if (options.action) return
      const token = realm.signIn(typed)
      if (!token) throw new Error('invalid_user_credentials')
      this.grant(token)
    },
    async updateToken() { if (!realm.tokens.has(this.token)) throw new Error('expired') },
    clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
  }
  const auth = new Idpass(adapter, {returnTo, fetch: realm.fetch, storage: device.storage})
  return {auth, calls}
}

const newDevice = () => ({storage: new MemoryStorage(), session: null})

// The user still has the old phone's link and a set of recovery codes, but not the old phone.
function lostPhone() {
  const realm = new TestRealm()
  const oldPhone = new TestAuthenticatorApp()
  const oldSecret = randomBytes(20)
  oldPhone.scan(oldSecret)
  const oldId = realm.link(oldSecret, 'Eski telefon')
  const codes = realm.issueRecoveryCodes()
  return {realm, oldPhone, oldId, codes}
}

// New phone: recovery code sign-in, then the new authenticator app replaces the old link.
async function moveToNewPhone({realm, oldId, codes}) {
  const phone = newDevice()
  const newApp = new TestAuthenticatorApp()
  const first = openPage(realm, phone, {typed: {password: realm.password, recoveryCode: codes[0]}})
  await first.auth.start()
  await first.auth.login()
  assert.equal(first.auth.state.authenticated, true)
  assert.equal(realm.recovery.length, 11, 'Keycloak kullanılan kurtarma kodunu siler')

  await first.auth.changeAuthenticator(oldId)
  assert.deepEqual(first.calls.at(-1), {redirectUri: returnTo, action: 'CONFIGURE_TOTP'})
  assert.equal(realm.otp.some(cred => cred.id === oldId), true, 'eski bağ yeni cihaz doğrulanana kadar kalır')
  newApp.scan(realm.page.secret)
  assert.equal(realm.page.submit(newApp.code(realm.now), 'Yeni telefon'), 'success')
  first.auth.close()

  const back = openPage(realm, phone, {returned: 'success'})
  assert.equal(await back.auth.completeAuthenticatorChange(), 'replaced')
  assert.equal(back.auth.state.authenticated, true)
  back.auth.close()
  return {newApp}
}

test('ID-P256-A kurtarma koduyla yeni telefona taşınan kullanıcı yeni doğrulama uygulamasıyla giriş yapar', async () => {
  const lost = lostPhone()
  const {realm} = lost
  const {newApp} = await moveToNewPhone(lost)
  assert.deepEqual(realm.otp.map(cred => cred.label), ['Yeni telefon'])

  realm.now += 90
  const later = openPage(realm, newDevice(), {typed: {password: realm.password, otp: newApp.code(realm.now)}})
  await later.auth.start()
  await later.auth.login()
  assert.deepEqual(later.auth.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(later.auth.identity, {issuer, subject: 'user-p256'})
  assert.equal(realm.recovery.length, 11, 'yeni uygulamayla girişte kurtarma kodu harcanmaz')
  later.auth.close()
})

test('ID-P256-B eski cihazın kodu ve tüketilen kurtarma kodu tekrar giriş açmaz', async () => {
  const lost = lostPhone()
  const {realm, oldPhone, codes} = lost
  await moveToNewPhone(lost)
  realm.now += 90

  const oldDevice = openPage(realm, newDevice(), {typed: {password: realm.password, otp: oldPhone.code(realm.now)}})
  await oldDevice.auth.start()
  await assert.rejects(oldDevice.auth.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.equal(oldDevice.auth.state.authenticated, false)
  assert.equal(oldDevice.auth.identity, null)

  const usedCode = openPage(realm, newDevice(), {typed: {password: realm.password, recoveryCode: codes[0]}})
  await usedCode.auth.start()
  await assert.rejects(usedCode.auth.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.deepEqual(usedCode.auth.state, {status: 'error', authenticated: false})
  assert.equal(usedCode.auth.identity, null)
  assert.equal(realm.recovery.length, 11, 'reddedilen giriş başka kod tüketmez')

  // The password alone never opens the account.
  const bare = openPage(realm, newDevice(), {typed: {password: realm.password}})
  await bare.auth.start()
  await assert.rejects(bare.auth.login(), {message: 'Kimlik işlemi tamamlanamadı'})
})
