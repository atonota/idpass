import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, ProtectedPage} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const clientId = realm.clients[0].clientId
// Keycloak 26 default: UPDATE_PASSWORD asks for the password again when the sign-in is older than 5 minutes.
const updatePasswordMaxAge = 300

const OLD = 'Eski-Parola-77'
const NEW = 'Yeni-Parola-77'

// Stands in for Keycloak 26.8: password storage, browser login and the UPDATE_PASSWORD
// application initiated action with re-authentication and the "cancel-aia" button.
// Only this class ever holds a password. Each test builds its own instance.
class LocalKeycloak {
  now = 10_000
  events = []
  #passwords = new Map()
  #users = new Map()
  #seq = 0

  constructor() {
    assert.equal(realm.resetPasswordAllowed, true)
    const disabled = (realm.requiredActions ?? []).find(action => action.alias === 'UPDATE_PASSWORD' && action.enabled === false)
    assert.equal(disabled, undefined, 'UPDATE_PASSWORD must stay enabled in keycloak.json')
  }

  createUser(email, password) {
    const user = Object.freeze({subject: 'user-' + (++this.#seq), email})
    this.#users.set(email, user)
    this.#passwords.set(user.subject, password)
    return user
  }

  // Direct password check of the login form, used to prove which password works.
  authenticate(email, password) {
    const user = this.#users.get(email)
    if (!user || this.#passwords.get(user.subject) !== password) return null
    return user
  }

  #tokens(user, authTime) {
    return {
      tokenParsed: {iss: issuer, sub: user.subject, azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, auth_time: authTime, email_verified: true},
      idTokenParsed: {iss: issuer, sub: user.subject, aud: clientId, azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, auth_time: authTime},
    }
  }

  // keycloak-js 26 adapter surface. The browser object plays the person on Keycloak's pages.
  adapter(browser) {
    const kc = this
    const adapter = {
      authenticated: false,
      authServerUrl: origin,
      realm: realm.realm,
      clientId,
      requests: [],
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        return false
      },
      clearToken() {
        adapter.authenticated = false
        adapter.tokenParsed = adapter.idTokenParsed = undefined
      },
      async logout() { kc.events.push('logout') },
      async updateToken() {
        if (!adapter.authenticated) throw new Error('no session')
        Object.assign(adapter, kc.#tokens(adapter.user, adapter.tokenParsed.auth_time))
        return true
      },
      async login(options = {}) {
        adapter.requests.push(options)
        assert.equal(options.redirectUri, returnTo)
        if (!options.action) {
          const user = kc.authenticate(browser.email, browser.password)
          if (!user) { kc.events.push('login-failed'); return }
          Object.assign(adapter, {authenticated: true, user}, kc.#tokens(user, kc.now))
          kc.events.push('login')
          return
        }
        assert.equal(options.action, 'UPDATE_PASSWORD')
        assert.equal(adapter.authenticated, true, 'Keycloak only runs the action for a live session')
        const status = kc.#updatePassword(adapter, browser.steps ?? {})
        adapter.onActionUpdate?.(status, options.action)
      },
    }
    return adapter
  }

  #updatePassword(adapter, steps) {
    const user = adapter.user
    if (this.now - adapter.tokenParsed.auth_time > updatePasswordMaxAge) {
      this.events.push('login-password.ftl')
      const answer = steps.reauthenticate
      if (answer === undefined || answer === 'cancel') return 'cancelled'
      if (this.#passwords.get(user.subject) !== answer) return 'error'
      Object.assign(adapter, this.#tokens(user, this.now))
    }
    this.events.push('login-update-password.ftl')
    const update = steps.update
    if (!update || update === 'cancel-aia') return 'cancelled'
    if (update.password !== update.confirm || !update.password) return 'error'
    this.#passwords.set(user.subject, update.password)
    this.events.push('password-updated')
    return 'success'
  }
}

// Fresh, isolated test area per example: own Keycloak, own user, own browser.
async function signedIn() {
  const keycloak = new LocalKeycloak()
  const user = keycloak.createUser('ayse@example.test', OLD)
  const browser = {email: user.email, password: OLD}
  const adapter = keycloak.adapter(browser)
  const app = new Idpass(adapter, {returnTo, locale: 'tr'})
  await app.start()
  await app.login()
  assert.equal(app.state.status, 'authenticated')
  return {keycloak, user, browser, adapter, app}
}

async function canSignIn(keycloak, email, password) {
  const browser = {email, password}
  const app = new Idpass(keycloak.adapter(browser), {returnTo})
  await app.login()
  const ok = app.state.authenticated
  app.close()
  return ok
}

test('ID-77-A geçerli yeniden doğrulama: yeni parola sonraki girişte çalışır', async () => {
  const {keycloak, user, browser, adapter, app} = await signedIn()
  keycloak.now += updatePasswordMaxAge + 60
  browser.steps = {reauthenticate: OLD, update: {password: NEW, confirm: NEW}}

  const state = await app.changePassword()

  assert.equal(state.status, 'authenticated')
  assert.equal(app.passwordChange, 'success')
  assert.deepEqual(app.identity, {issuer, subject: user.subject})
  assert.deepEqual(keycloak.events.slice(-3), ['login-password.ftl', 'login-update-password.ftl', 'password-updated'])
  const request = adapter.requests.at(-1)
  assert.deepEqual(request, {redirectUri: returnTo, locale: 'tr', action: 'UPDATE_PASSWORD'})
  assert.doesNotMatch(JSON.stringify({request, state, change: app.passwordChange}), new RegExp(`${OLD}|${NEW}`))

  await app.logout()
  assert.equal(app.state.status, 'guest')
  assert.equal(await canSignIn(keycloak, user.email, NEW), true)
  assert.equal(await canSignIn(keycloak, user.email, OLD), false)
})

test('ID-77-B yarıda kesilen doğrulama: önceki parola korunur', async () => {
  const {keycloak, user, browser, app} = await signedIn()
  keycloak.now += updatePasswordMaxAge + 60
  browser.steps = {reauthenticate: 'cancel', update: {password: NEW, confirm: NEW}}

  const state = await app.changePassword()

  assert.equal(app.passwordChange, 'cancelled')
  assert.equal(state.status, 'authenticated')
  assert.equal(keycloak.events.includes('login-update-password.ftl'), false)
  assert.equal(keycloak.events.includes('password-updated'), false)

  await app.logout()
  assert.equal(await canSignIn(keycloak, user.email, OLD), true)
  assert.equal(await canSignIn(keycloak, user.email, NEW), false)
})

test('ID-77 yeni parola ekranında vazgeçmek ve yanlış parola önceki parolayı korur', async () => {
  const cancelled = await signedIn()
  cancelled.browser.steps = {update: 'cancel-aia'}
  await cancelled.app.changePassword()
  assert.equal(cancelled.app.passwordChange, 'cancelled')
  assert.equal(cancelled.keycloak.events.includes('login-password.ftl'), false, 'fresh sign-in needs no second check')
  assert.equal(await canSignIn(cancelled.keycloak, cancelled.user.email, OLD), true)

  const wrong = await signedIn()
  wrong.keycloak.now += updatePasswordMaxAge + 1
  wrong.browser.steps = {reauthenticate: 'Yanlis-Parola', update: {password: NEW, confirm: NEW}}
  await wrong.app.changePassword()
  assert.equal(wrong.app.passwordChange, 'error')
  assert.equal(await canSignIn(wrong.keycloak, wrong.user.email, OLD), true)
  assert.equal(await canSignIn(wrong.keycloak, wrong.user.email, NEW), false)
})

test('ID-77 parola değişikliği yalnız açık oturumda başlar ve Frappe yolunda da çalışır', async () => {
  const keycloak = new LocalKeycloak()
  const user = keycloak.createUser('mehmet@example.test', OLD)
  const browser = {email: user.email, password: OLD, steps: {update: {password: NEW, confirm: NEW}}}
  const adapter = keycloak.adapter(browser)
  const guest = new Idpass(adapter, {returnTo})
  await guest.start()
  await assert.rejects(guest.changePassword(), {message: 'Giriş gerekli'})
  assert.equal(adapter.requests.length, 0)
  guest.close()
  assert.equal(adapter.onActionUpdate, undefined)

  const view = fromFrappe(keycloak.adapter(browser), {lang: 'en_GB', user: 'Administrator'}, {returnTo})
  await assert.rejects(view.changePassword(), {message: 'Giriş gerekli'}, 'Frappe boot is not proof of sign-in')
  await view.login()
  const page = new ProtectedPage(view, async () => 'hesap')
  assert.equal(await page.open(), 'hesap')
  await view.changePassword()
  assert.equal(view.passwordChange, 'success')
  assert.equal(view.state.status, 'authenticated')
  await view.logout()
  await assert.rejects(view.changePassword(), {message: 'Giriş gerekli'})
  assert.equal(await canSignIn(keycloak, user.email, NEW), true)
})
