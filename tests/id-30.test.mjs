import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac, randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
const returnTo = 'http://localhost:5173/'

// RFC 6238 code with the realm's OTP policy. The test-only authenticator app uses it.
function totp(secret, time, {otpPolicyAlgorithm, otpPolicyDigits, otpPolicyPeriod} = realm) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(time / otpPolicyPeriod)))
  const hash = createHmac(otpPolicyAlgorithm.replace(/^Hmac/, '').toLowerCase(), secret).update(counter).digest()
  const offset = hash[hash.length - 1] & 0xf
  const value = (hash.readUInt32BE(offset) & 0x7fffffff) % 10 ** otpPolicyDigits
  return String(value).padStart(otpPolicyDigits, '0')
}

// Authenticator app used only in this test. It holds the secret it scanned.
class TestAuthenticatorApp {
  #secret
  scan(secret) { this.#secret = secret }
  code(time) { return totp(this.#secret, time) }
}

// Stands in for Keycloak 26: the account console, the CONFIGURE_TOTP setup page and the browser login.
// Like Keycloak it stores the credential only after the first valid code from the setup page.
class LocalKeycloak {
  users = new Map()
  now = 1_800_000_000
  page = null
  log = []

  register(email) {
    const user = {id: 'u' + (this.users.size + 1), email, otp: []}
    this.users.set(user.id, user)
    return user
  }

  // Keycloak account console, "Signing in" section.
  accountMethods(user) {
    const otp = this.users.get(user.id).otp
    return {setupAvailable: true, authenticatorApps: otp.map(credential => credential.label)}
  }

  #valid(secret, code) {
    if (typeof code !== 'string') return false
    const window = realm.otpPolicyLookAheadWindow
    for (let step = -window; step <= window; step++) {
      if (totp(secret, this.now + step * realm.otpPolicyPeriod) === code) return true
    }
    return false
  }

  adapter(user, {typed} = {}) {
    const server = this
    const adapter = {
      authenticated: false,
      init: async () => false,
      async login(options) {
        server.log.push(JSON.stringify(options))
        if (options?.action === 'CONFIGURE_TOTP') {
          assert.equal(adapter.authenticated, true)
          const secret = randomBytes(20)
          return new Promise(done => {
            const finish = status => { server.page = null; adapter.onActionUpdate?.(status, 'CONFIGURE_TOTP'); done() }
            server.page = {
              secret,
              submit(code, label) {
                if (!server.#valid(secret, code)) return 'invalid'
                server.users.get(user.id).otp.push({label, secret})
                finish('success')
                return 'saved'
              },
              cancel: () => finish('cancelled'),
              // Closing the tab never redirects back. The page state just disappears.
              close: () => { server.page = null },
            }
          })
        }
        const otp = server.users.get(user.id).otp
        if (otp.length && !otp.some(credential => server.#valid(credential.secret, typed?.()))) {
          throw new Error('invalid_user_credentials')
        }
        adapter.authenticated = true
        Object.assign(adapter, claims(user.id))
      },
      clearToken() { adapter.authenticated = false },
      logout: async () => {},
      updateToken: async () => true,
    }
    return adapter
  }
}

async function signedIn(keycloak, member, options) {
  const app = new Idpass(keycloak.adapter(member, options), {returnTo, locale: 'tr'})
  await app.login()
  assert.equal(app.state.authenticated, true)
  return app
}

test('Yerel ayar Keycloak doğrulama uygulaması kuralını tanımlar', () => {
  assert.equal(realm.otpPolicyType, 'totp')
  assert.equal(realm.otpPolicyDigits, 6)
  assert.equal(realm.otpPolicyPeriod, 30)
  assert.ok(realm.otpPolicyLookAheadWindow >= 0)
})

test('Kurulum yalnız giriş yapmış üyeye açılır', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('yeni@example.test')
  const app = new Idpass(keycloak.adapter(member), {returnTo})
  await assert.rejects(app.configureAuthenticator(), /Giriş gerekli/)
  assert.equal(keycloak.page, null)
})

test('ID-30-A uygulama bağlanır, geçerli kodla yöntem hesapta görünür ve sonraki girişte kullanılır', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('yeni@example.test')
  const phone = new TestAuthenticatorApp()
  assert.deepEqual(keycloak.accountMethods(member), {setupAvailable: true, authenticatorApps: []})

  const app = await signedIn(keycloak, member)
  const seen = []
  app.subscribe(state => seen.push(state))
  const setup = app.configureAuthenticator()
  await new Promise(resolve => setImmediate(resolve))
  assert.deepEqual(JSON.parse(keycloak.log.at(-1)), {redirectUri: returnTo, locale: 'tr', action: 'CONFIGURE_TOTP'})

  phone.scan(keycloak.page.secret)
  const wrong = phone.code(keycloak.now).replace(/\d/g, digit => String((Number(digit) + 1) % 10))
  assert.equal(keycloak.page.submit(wrong, 'Telefon'), 'invalid')
  assert.deepEqual(keycloak.accountMethods(member).authenticatorApps, [])
  assert.equal(keycloak.page.submit(phone.code(keycloak.now), 'Telefon'), 'saved')
  await setup

  assert.deepEqual(app.lastAction, {action: 'CONFIGURE_TOTP', status: 'success'})
  assert.deepEqual(app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(keycloak.accountMethods(member).authenticatorApps, ['Telefon'])
  const shown = JSON.stringify([seen, app.state, app.lastAction, app.identity])
  assert.equal(shown.includes(keycloak.users.get(member.id).otp[0].secret.toString('hex')), false)
  assert.equal(shown.includes(phone.code(keycloak.now)), false)
  await app.logout()

  keycloak.now += 120
  const noCode = new Idpass(keycloak.adapter(member), {returnTo})
  await assert.rejects(noCode.login(), /Kimlik işlemi tamamlanamadı/)
  assert.equal(noCode.state.authenticated, false)
  const next = await signedIn(keycloak, member, {typed: () => phone.code(keycloak.now)})
  assert.equal(next.identity.subject, member.id)
})

test('ID-30-B kurulum doğrulanmadan kapatılırsa hesaba yeni yöntem eklenmez', async () => {
  const keycloak = new LocalKeycloak()
  const member = keycloak.register('deneme@example.test')
  const phone = new TestAuthenticatorApp()

  const app = await signedIn(keycloak, member)
  app.configureAuthenticator()
  await new Promise(resolve => setImmediate(resolve))
  phone.scan(keycloak.page.secret)
  keycloak.page.close()
  app.close()
  assert.deepEqual(keycloak.accountMethods(member).authenticatorApps, [])

  // The user opens the app again. No action result comes back and login still needs no code.
  const again = await signedIn(keycloak, member)
  assert.equal(again.lastAction, null)

  const cancelled = again.configureAuthenticator()
  await new Promise(resolve => setImmediate(resolve))
  phone.scan(keycloak.page.secret)
  keycloak.page.cancel()
  await cancelled
  assert.deepEqual(again.lastAction, {action: 'CONFIGURE_TOTP', status: 'cancelled'})
  assert.deepEqual(again.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(keycloak.accountMethods(member).authenticatorApps, [])

  keycloak.now += 120
  await signedIn(keycloak, member)
})

test('Keycloak dışı eylem sonucu kabul edilmez ve kapatınca dinleyici bırakılır', async () => {
  const adapter = {authenticated: false, init: async () => false}
  const app = new Idpass(adapter, {returnTo})
  adapter.onActionUpdate('saved', 'CONFIGURE_TOTP')
  adapter.onActionUpdate('success')
  assert.equal(app.lastAction, null)
  app.close()
  assert.equal(adapter.onActionUpdate, undefined)
})
