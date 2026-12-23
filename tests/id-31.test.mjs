import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`

function parseProperties(path) {
  return Object.fromEntries(read(path)
    .split('\n')
    .filter(line => line && !line.startsWith('#') && line.includes('='))
    .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]))
}
const messages = {
  tr: parseProperties('theme/login/messages/messages_tr.properties'),
  en: parseProperties('theme/login/messages/messages_en.properties'),
}

// What the theme template puts on the page after a failed attempt.
// The password macro of keycloak.v2/field.ftl renders value="" unless the template passes a value.
function renderTemplate(page, locale, messageKey, typedAddress) {
  const template = read('theme/login/' + page)
  const passwordCall = template.match(/<@field\.password [^>]*>/)
  return Object.freeze({
    page,
    locale,
    error: messages[locale][messageKey],
    username: page === 'login-password.ftl' ? null : typedAddress,
    password: passwordCall && /\svalue=/.test(passwordCall[0]) ? 'kept' : '',
    passwordField: passwordCall !== null,
    retryButton: /<@buttons\.loginButton\s*\/>/.test(template),
    forgotPassword: realm.resetPasswordAllowed &&
      (/href="\$\{url\.loginResetCredentialsUrl\}"[^>]*>\$\{msg\("doForgotPassword"\)\}<\/a>/.test(template) ||
       /<@field\.password [^>]*forgotPassword=realm\.resetPasswordAllowed/.test(template))
      ? messages[locale].doForgotPassword : null,
  })
}

// Stands in for the Keycloak 26.8.2 browser flow with this realm and theme.
// Message keys come from the 26.8.2 authenticator classes:
// UsernamePasswordForm uses invalidUserMessage for an unknown address and for a wrong password.
// UsernameForm (username first) uses invalidUsernameOrEmailMessage when e-mail login is on.
// PasswordForm (second step) uses invalidPasswordMessage.
class LocalKeycloak {
  users = new Map()
  log = []
  #seq = 0
  #sessions = new Map()

  constructor(flow = 'username-password') { this.flow = flow }

  addUser(email, password) {
    const user = Object.freeze({subject: 'user-' + (++this.#seq), email: email.toLowerCase()})
    this.users.set(user.email, {user, password})
    return user
  }

  openLogin(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const requested = url.searchParams.get('ui_locales')
    const locale = realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
    const code = 'tab-' + (++this.#seq)
    this.#sessions.set(code, {locale})
    const page = this.flow === 'username-first' ? 'login-username.ftl' : 'login.ftl'
    return {code, ...renderTemplate(page, locale, null, '')}
  }

  submit(code, {username, password}) {
    const session = this.#sessions.get(code)
    assert.ok(session, 'active login session is required')
    // Keycloak logs the event type only. The password never enters the log.
    this.log.push({type: 'LOGIN_ERROR'})
    const record = this.users.get(String(username).trim().toLowerCase())
    if (this.flow === 'username-first') {
      if (!record) return {code, ...renderTemplate('login-username.ftl', session.locale, 'invalidUsernameOrEmailMessage', username)}
      session.user = record
      if (password === undefined) return {code, ...renderTemplate('login-password.ftl', session.locale, null, username)}
    }
    if (record && record.password === password) {
      this.log.pop()
      this.#sessions.delete(code)
      return {page: 'redirect', subject: record.user.subject}
    }
    const page = this.flow === 'username-first' ? 'login-password.ftl' : 'login.ftl'
    const key = this.flow === 'username-first' ? 'invalidPasswordMessage' : 'invalidUserMessage'
    return {code, ...renderTemplate(page, session.locale, key, username)}
  }

  adapter(browser) {
    const keycloak = this
    const adapter = {
      authenticated: false,
      authServerUrl: origin,
      realm: realm.realm,
      clientId: realm.clients[0].clientId,
      async init() { return false },
      async login(options = {}) {
        const url = new URL(`${issuer}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', adapter.clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('code_challenge_method', 'S256')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        browser.screen = keycloak.openLogin(url.href)
        // The page stays on Keycloak until the person signs in.
        const result = await browser.signedIn
        if (result) {
          adapter.authenticated = true
          adapter.tokenParsed = {iss: issuer, sub: result.subject, azp: adapter.clientId,
            exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
        }
      },
    }
    return adapter
  }
}

class Browser {
  screen = null
  #resolve
  signedIn = new Promise(resolve => { this.#resolve = resolve })

  constructor(keycloak) { this.keycloak = keycloak }

  type(fields) {
    const reply = this.keycloak.submit(this.screen.code, fields)
    if (reply.page === 'redirect') this.#resolve(reply)
    else this.screen = reply
    return reply
  }

  leave() { this.#resolve(null) }
}

async function failedAttempt(keycloak, address, password, locale) {
  const browser = new Browser(keycloak)
  const app = new Idpass(keycloak.adapter(browser), {returnTo, locale})
  const pending = app.login()
  await new Promise(resolve => setImmediate(resolve))
  assert.ok(browser.screen, 'login page must be open')
  let screen = browser.type({username: address, password: keycloak.flow === 'username-first' ? undefined : password})
  if (screen.page === 'login-password.ftl') screen = browser.type({username: address, password})
  return {app, browser, pending, screen}
}

const registered = 'kayitli@example.test'
const unregistered = 'kayitsiz@example.test'
const wrongPassword = 'Yanlis-Parola-31'

test('ID-31-A kayıtlı adrese yanlış parola girilince oturum açılmaz, tekrar deneme ve parola yenileme görünür', async () => {
  const keycloak = new LocalKeycloak()
  const user = keycloak.addUser(registered, 'Dogru-Parola-31')
  const {app, browser, pending, screen} = await failedAttempt(keycloak, registered, wrongPassword)

  assert.equal(screen.page, 'login.ftl')
  assert.equal(screen.error, messages.tr.invalidUserMessage)
  assert.equal(screen.password, '')
  assert.equal(screen.retryButton, true)
  assert.equal(screen.forgotPassword, messages.tr.doForgotPassword)
  assert.equal(app.state.authenticated, false)
  assert.equal(app.identity, null)
  assert.equal(JSON.stringify(keycloak.log).includes(wrongPassword), false)

  // A retry on the same page with the right password signs in.
  browser.type({username: registered, password: 'Dogru-Parola-31'})
  await pending
  assert.equal(app.state.authenticated, true)
  assert.equal(app.identity.subject, user.subject)
})

test('ID-31-B kayıtsız adresle aynı hata hesabın olup olmadığını açıklamaz', async () => {
  for (const flow of ['username-password', 'username-first']) {
    for (const locale of ['tr', 'en']) {
      const keycloak = new LocalKeycloak(flow)
      keycloak.addUser(registered, 'Dogru-Parola-31')
      const known = await failedAttempt(keycloak, registered, wrongPassword, locale)
      const unknown = await failedAttempt(keycloak, unregistered, wrongPassword, locale)

      const {code: _a, username: _u1, page: _p1, passwordField: _f1, ...knownView} = known.screen
      const {code: _b, username: _u2, page: _p2, passwordField: _f2, ...unknownView} = unknown.screen
      assert.deepEqual(knownView, unknownView, `${flow} ${locale}: the explanation must be the same`)
      assert.equal(knownView.error, messages[locale].invalidUserMessage, `${flow} ${locale}`)
      assert.equal(unknownView.password, '')
      assert.equal(unknownView.retryButton, true)
      assert.equal(unknownView.forgotPassword, messages[locale].doForgotPassword, `${flow} ${locale}: recovery must stay visible`)
      for (const view of [knownView, unknownView]) {
        assert.equal(view.error.toLowerCase().includes('@example.test'), false)
      }
      assert.deepEqual(known.app.state, unknown.app.state)
      assert.equal(known.app.state.authenticated, false)
      known.browser.leave()
      unknown.browser.leave()
      await Promise.all([known.pending, unknown.pending])
    }
  }
})

test('Hatalı giriş iletileri hesap varlığını açıklamaz ve parola alanı boş gelir', () => {
  for (const locale of ['tr', 'en']) {
    const text = messages[locale]
    for (const key of ['invalidUsernameMessage', 'invalidUsernameOrEmailMessage', 'invalidPasswordMessage',
      'accountTemporarilyDisabledMessage', 'accountPermanentlyDisabledMessage']) {
      assert.equal(text[key], text.invalidUserMessage, `${locale}.${key}`)
    }
  }
  for (const page of ['login.ftl', 'login-password.ftl']) {
    assert.doesNotMatch(read('theme/login/' + page), /<@field\.password [^>]*\svalue=/)
  }
})
