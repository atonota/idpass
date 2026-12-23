import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const clientId = realm.clients[0].clientId

function parseProperties(path) {
  const entries = read(path)
    .split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  return Object.fromEntries(entries)
}

const loginMessages = {
  tr: parseProperties('theme/login/messages/messages_tr.properties'),
  en: parseProperties('theme/login/messages/messages_en.properties'),
}
const emailMessages = {
  tr: parseProperties('theme/email/messages/messages_tr.properties'),
  en: parseProperties('theme/email/messages/messages_en.properties'),
}

// Renders the real plain-text reset template with the few FreeMarker forms it uses.
function renderResetText(locale, link, lifespan) {
  const msg = emailMessages[locale]
  const format = (key, arg = '') => {
    assert.ok(msg[key], `missing email message ${key} (${locale})`)
    return msg[key].replace('{0}', arg)
  }
  return read('theme/email/text/password-reset.ftl')
    .replace(/^<#ftl[^>]*>\n/, '')
    .replace(/\$\{msg\("atExpiry", linkExpirationFormatter\(linkExpiration\)\)\}/g, () => format('atExpiry', `${lifespan / 60} dk`))
    .replace(/\$\{msg\("(\w+)", realmName\)\}/g, (_, key) => format(key, realm.realm))
    .replace(/\$\{msg\("(\w+)"\)\}/g, (_, key) => format(key))
    .replace(/\$\{realmName\}/g, realm.realm)
    .replace(/\$\{link\}/g, link)
}

// Stands in for Keycloak 26.8 with keycloak.json and the identity theme.
// Like LoginActionsService, the reset token is marked used only after the new password is saved
// (INVALIDATE_ACTION_TOKEN), and a used token answers with expiredActionMessage.
class LocalKeycloak {
  mailbox = []
  now = 1_000
  #users = new Map()
  #sessions = new Map()
  #tokens = new Map()
  #usedTokens = new Set()
  #codes = new Map()
  #seq = 0

  createUser(email, password) {
    const subject = 'user-' + (++this.#seq)
    this.#users.set(subject, {subject, email, password, roles: Object.freeze(['default-roles-' + realm.realm])})
    return subject
  }

  // Test-only view. The password never leaves the provider.
  account(subject) {
    const {email, roles} = this.#users.get(subject)
    return {subject, email, roles}
  }

  #locale(requested) {
    return realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
  }

  #errorPage(locale, key) {
    assert.ok(loginMessages[locale][key], `missing login message ${key} (${locale})`)
    return Object.freeze({page: 'error.ftl', locale, messageKey: key, message: loginMessages[locale][key]})
  }

  open(urlString) {
    const url = new URL(urlString)
    const base = `/realms/${realm.realm}`
    const locale = this.#locale(url.searchParams.get('ui_locales'))
    if (url.pathname === base + '/protocol/openid-connect/auth') {
      assert.equal(url.searchParams.get('client_id'), clientId)
      assert.equal(url.searchParams.get('redirect_uri'), returnTo)
      assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
      const sessionCode = 'login-' + (++this.#seq)
      this.#sessions.set(sessionCode, {kind: 'login', locale})
      return Object.freeze({page: 'login.ftl', locale, sessionCode})
    }
    if (url.pathname === base + '/protocol/openid-connect/forgot-credentials') {
      assert.equal(realm.resetPasswordAllowed, true)
      assert.equal(url.searchParams.get('redirect_uri'), returnTo)
      const sessionCode = 'reset-' + (++this.#seq)
      this.#sessions.set(sessionCode, {kind: 'reset', locale})
      return Object.freeze({page: 'login-reset-password.ftl', locale, sessionCode})
    }
    if (url.pathname === base + '/login-actions/action-token') {
      return this.#openActionToken(url.searchParams.get('key'), locale)
    }
    throw new Error('unexpected path ' + url.pathname)
  }

  #openActionToken(key, locale) {
    const token = this.#tokens.get(key)
    if (!token) return this.#errorPage(locale, 'expiredActionTokenNoSessionMessage')
    locale = token.locale
    if (this.now > token.expiresAt) return this.#errorPage(locale, 'expiredActionTokenNoSessionMessage')
    if (this.#usedTokens.has(key)) return this.#errorPage(locale, 'expiredActionMessage')
    const sessionCode = 'update-' + (++this.#seq)
    this.#sessions.set(sessionCode, {kind: 'update', locale, key, subject: token.subject})
    return Object.freeze({page: 'login-update-password.ftl', locale, sessionCode})
  }

  #take(sessionCode, kind) {
    const session = this.#sessions.get(sessionCode)
    assert.equal(session?.kind, kind, 'active ' + kind + ' session is required')
    this.#sessions.delete(sessionCode)
    return session
  }

  #signIn(subject) {
    const code = 'code-' + (++this.#seq)
    this.#codes.set(code, subject)
    return Object.freeze({page: 'redirect', location: `${returnTo}?code=${code}`})
  }

  submitLogin(sessionCode, email, password) {
    const session = this.#take(sessionCode, 'login')
    const user = [...this.#users.values()].find(candidate => candidate.email === email.trim().toLowerCase())
    if (!user || user.password !== password) {
      return Object.freeze({page: 'login.ftl', locale: session.locale, messageKey: 'invalidUserMessage', message: loginMessages[session.locale].invalidUserMessage})
    }
    return this.#signIn(user.subject)
  }

  submitResetForm(sessionCode, email) {
    const session = this.#take(sessionCode, 'reset')
    const user = [...this.#users.values()].find(candidate => candidate.email === email.trim().toLowerCase())
    if (user) {
      const key = 'act-' + (++this.#seq)
      const lifespan = realm.actionTokenGeneratedByUserLifespan
      this.#tokens.set(key, {subject: user.subject, expiresAt: this.now + lifespan, locale: session.locale})
      const link = `${issuer}/login-actions/action-token?key=${key}&client_id=${encodeURIComponent(clientId)}`
      this.mailbox.push(Object.freeze({to: user.email, link, body: renderResetText(session.locale, link, lifespan)}))
    }
    return Object.freeze({page: 'login.ftl', locale: session.locale, messageKey: 'emailSentMessage'})
  }

  submitNewPassword(sessionCode, password, confirm) {
    const session = this.#take(sessionCode, 'update')
    assert.equal(password, confirm)
    const user = this.#users.get(session.subject)
    user.password = password
    this.#usedTokens.add(session.key)
    return this.#signIn(user.subject)
  }

  #exchange(code) {
    const subject = this.#codes.get(code)
    this.#codes.delete(code)
    return subject
  }

  // keycloak-js 26 surface used by Idpass. Tokens stay inside this object.
  adapter(browser) {
    const server = this
    return {
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        const code = browser.location ? new URL(browser.location).searchParams.get('code') : null
        const subject = code ? server.#exchange(code) : undefined
        if (!subject) return false
        const now = Math.floor(Date.now() / 1000)
        Object.assign(this, {
          authenticated: true,
          authServerUrl: origin,
          realm: realm.realm,
          clientId,
          tokenParsed: {iss: issuer, sub: subject, azp: clientId, exp: now + 300, email_verified: true},
        })
        return true
      },
      async createLoginUrl(options = {}) {
        const url = new URL(`${issuer}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        url.searchParams.set('code_challenge', 'pkce-challenge')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        return url.href
      },
      async login(options = {}) {
        browser.visit(await this.createLoginUrl(options))
      },
      async logout() {
        this.authenticated = false
        browser.visit(returnTo)
      },
      clearToken() {
        this.authenticated = false
        this.tokenParsed = undefined
      },
    }
  }
}

// One browser tab. Leaving the app ends that page's Idpass instance.
class Browser {
  #keycloak
  screen = null
  location = null

  constructor(keycloak) {
    this.#keycloak = keycloak
  }

  visit = url => {
    if (url.startsWith(returnTo)) {
      this.location = url
      this.screen = Object.freeze({page: 'app'})
      return
    }
    this.location = url
    this.screen = this.#keycloak.open(url)
  }

  #follow(reply) {
    if (reply.page === 'redirect') this.visit(reply.location)
    else this.screen = reply
    return this.screen
  }

  // Opens the app page and starts a fresh Idpass client for it.
  async openApp(settings = {}) {
    const app = new Idpass(this.#keycloak.adapter(this), {returnTo, navigate: this.visit, ...settings})
    await app.start()
    return app
  }

  submitResetEmail(email) {
    assert.equal(this.screen.page, 'login-reset-password.ftl')
    return this.#follow(this.#keycloak.submitResetForm(this.screen.sessionCode, email))
  }

  submitNewPassword(password) {
    assert.equal(this.screen.page, 'login-update-password.ftl')
    return this.#follow(this.#keycloak.submitNewPassword(this.screen.sessionCode, password, password))
  }

  submitLogin(email, password) {
    assert.equal(this.screen.page, 'login.ftl')
    return this.#follow(this.#keycloak.submitLogin(this.screen.sessionCode, email, password))
  }
}

const email = 'deneme@example.test'
const oldPassword = 'Eski-Parola-2026'
const newPassword = 'Yeni-Parola-2026'

// The test account asks for one reset link through the app and saves a new password in Keycloak.
async function resetOnce(settings = {}) {
  const keycloak = new LocalKeycloak()
  const subject = keycloak.createUser(email, oldPassword)
  const rolesBefore = keycloak.account(subject).roles
  const browser = new Browser(keycloak)

  const guest = await browser.openApp(settings)
  assert.equal(guest.state.status, 'guest')
  await guest.resetPassword()
  browser.submitResetEmail(email)
  assert.equal(keycloak.mailbox.length, 1)
  const [mail] = keycloak.mailbox

  browser.visit(mail.link)
  assert.equal(browser.screen.page, 'login-update-password.ftl')
  browser.submitNewPassword(newPassword)
  assert.equal(browser.screen.page, 'app')
  const signedIn = await browser.openApp(settings)
  assert.equal(signedIn.state.status, 'authenticated')
  assert.deepEqual(signedIn.identity, {issuer, subject})
  await signedIn.logout()
  assert.equal(signedIn.state.status, 'guest')

  return {keycloak, browser, subject, mail, rolesBefore}
}

test('ID-07-A parola değişince aynı bağlantı yeniden açılmaz ve yeni parola ile giriş başarılı olur', async () => {
  const {keycloak, browser, subject, mail, rolesBefore} = await resetOnce()

  browser.visit(mail.link)
  assert.equal(browser.screen.page, 'error.ftl')
  assert.equal(browser.screen.messageKey, 'expiredActionMessage')
  // The page must say the link no longer works. "Expired" alone misleads after a used link.
  assert.match(browser.screen.message, /bağlantı/i)
  assert.match(browser.screen.message, /yeni bağlantı/i)

  const app = await browser.openApp()
  await app.login()
  browser.submitLogin(email, newPassword)
  assert.equal(browser.screen.page, 'app')
  const signedIn = await browser.openApp()
  assert.equal(signedIn.state.status, 'authenticated')
  assert.deepEqual(signedIn.identity, {issuer, subject})
  assert.deepEqual(keycloak.account(subject).roles, rolesBefore)
})

test('ID-07-B kullanılmış bağlantı ve eski parola tekrar çalışmaz', async () => {
  const {keycloak, browser, subject, mail, rolesBefore} = await resetOnce({locale: 'en-GB'})

  assert.match(mail.body, /only once/i)
  assert.equal(mail.body.includes(newPassword), false)
  assert.equal(mail.body.includes(oldPassword), false)

  for (let attempt = 0; attempt < 2; attempt++) {
    browser.visit(mail.link)
    assert.equal(browser.screen.page, 'error.ftl')
    assert.equal(browser.screen.messageKey, 'expiredActionMessage')
    assert.equal(browser.screen.message, loginMessages.en.expiredActionMessage)
    assert.match(browser.screen.message, /link/i)
  }

  const app = await browser.openApp({locale: 'en-GB'})
  await app.login()
  browser.submitLogin(email, oldPassword)
  assert.equal(browser.screen.page, 'login.ftl')
  assert.equal(browser.screen.messageKey, 'invalidUserMessage')
  const stillGuest = await browser.openApp({locale: 'en-GB'})
  assert.equal(stillGuest.state.status, 'guest')
  assert.equal(stillGuest.identity, null)
  assert.deepEqual(keycloak.account(subject).roles, rolesBefore)
})

test('Sıfırlama e-postası bağlantının tek kullanımlık olduğunu iki dilde söyler', () => {
  for (const path of ['theme/email/html/password-reset.ftl', 'theme/email/text/password-reset.ftl']) {
    assert.match(read(path), /msg\("atResetOnce"\)/)
  }
  assert.match(renderResetText('tr', 'http://x.test/l', 900), /yalnız bir kez/i)
  assert.match(renderResetText('en', 'http://x.test/l', 900), /only once/i)
  for (const lang of ['tr', 'en']) {
    for (const key of ['expiredActionMessage', 'expiredActionTokenNoSessionMessage']) {
      assert.ok(loginMessages[lang][key])
    }
  }
})
