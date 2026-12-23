import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`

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

// In-memory test mailbox. Real SMTP sending is disabled so no external message ever leaves the test.
class TestMailbox {
  realDelivery = false
  #messages = []

  get messages() { return [...this.#messages] }

  inbox(address) {
    const target = address.trim().toLowerCase()
    return this.#messages.filter(mail => mail.to === target)
  }

  deliver(mail) {
    assert.equal(this.realDelivery, false, 'real mail delivery must stay off in tests')
    this.#messages.push(Object.freeze({...mail}))
  }
}

// Stands in for Keycloak 26.8 OIDC forgot-credentials and Reset Credentials flow using keycloak.json and theme files.
class LocalKeycloak {
  mailbox = new TestMailbox()
  users = new Map()
  now = 1_000
  #sessions = new Map()
  #tokens = new Map()
  #seq = 0

  registerExistingUser(email) {
    const normalized = email.trim().toLowerCase()
    const user = Object.freeze({
      issuer,
      subject: 'user-' + (++this.#seq),
      email: normalized,
      enabled: true,
    })
    this.users.set(user.subject, user)
    return user
  }

  #resolveLocale(requested) {
    return requested && realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
  }

  openLogin(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    assert.equal(url.searchParams.get('client_id'), realm.clients[0].clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const locale = this.#resolveLocale(url.searchParams.get('ui_locales'))
    const sessionCode = 's-' + (++this.#seq)
    this.#sessions.set(sessionCode, {locale, clientId: url.searchParams.get('client_id'), redirectUri: returnTo})
    return Object.freeze({
      status: 200,
      page: 'login.ftl',
      locale,
      forgotPasswordText: realm.resetPasswordAllowed ? loginMessages[locale].doForgotPassword : null,
      loginResetCredentialsUrl: realm.resetPasswordAllowed
        ? `${origin}/realms/${realm.realm}/login-actions/reset-credentials?client_id=${encodeURIComponent(realm.clients[0].clientId)}&tab_id=${sessionCode}`
        : null,
    })
  }

  openForgotCredentials(urlString) {
    assert.equal(realm.resetPasswordAllowed, true)
    const url = new URL(urlString)
    const validPath = url.pathname === `/realms/${realm.realm}/protocol/openid-connect/forgot-credentials` ||
      url.pathname === `/realms/${realm.realm}/login-actions/reset-credentials`
    assert.equal(validPath, true, `unexpected reset path: ${url.pathname}`)
    assert.equal(url.searchParams.get('client_id'), realm.clients[0].clientId)
    if (url.pathname.endsWith('/forgot-credentials')) {
      assert.equal(url.searchParams.get('redirect_uri'), returnTo)
      assert.equal(url.searchParams.get('response_type'), 'code')
      assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    }
    const locale = this.#resolveLocale(url.searchParams.get('ui_locales'))
    const sessionCode = 'reset-' + (++this.#seq)
    this.#sessions.set(sessionCode, {locale, clientId: realm.clients[0].clientId, redirectUri: returnTo})
    return Object.freeze({
      status: 200,
      page: 'login-reset-password.ftl',
      locale,
      sessionCode,
      title: loginMessages[locale].emailForgotTitle,
      instruction: realm.duplicateEmailsAllowed
        ? loginMessages[locale].emailInstructionUsername
        : loginMessages[locale].emailInstruction,
    })
  }

  submitResetForm(sessionCode, submittedAddress) {
    const session = this.#sessions.get(sessionCode)
    assert.ok(session, 'active reset session is required')
    this.#sessions.delete(sessionCode)
    const trimmed = String(submittedAddress ?? '').trim()
    if (!trimmed) {
      return Object.freeze({
        status: 200,
        page: 'login-reset-password.ftl',
        locale: session.locale,
        fieldError: loginMessages[session.locale].missingUsernameMessage,
      })
    }

    const normalized = trimmed.toLowerCase()
    const user = [...this.users.values()].find(candidate => candidate.enabled && candidate.email === normalized)

    if (user) {
      const tokenKey = 'act-' + (++this.#seq)
      const lifespan = realm.actionTokenGeneratedByUserLifespan
      const expiresAt = this.now + lifespan
      const link = `${origin}/realms/${realm.realm}/login-actions/action-token?key=${tokenKey}&client_id=${encodeURIComponent(session.clientId)}`
      this.#tokens.set(tokenKey, {subject: user.subject, expiresAt})
      const msg = emailMessages[session.locale]
      const expiryText = msg.atExpiry.replace('{0}', `${Math.floor(lifespan / 60)} dk`)
      const body = [
        msg.atResetTitle,
        msg.atResetIntro.replace('{0}', realm.realm),
        link,
        expiryText,
        msg.atResetNote,
      ].join('\n')
      this.mailbox.deliver({
        from: realm.smtpServer.from,
        to: user.email,
        subject: msg.passwordResetSubject,
        link,
        expiresIn: lifespan,
        expiresAt,
        body,
      })
    }

    // Keycloak forks with the exact same neutral message whether the address exists or not.
    return Object.freeze({
      status: 200,
      page: 'login.ftl',
      locale: session.locale,
      messageType: 'success',
      messageKey: 'emailSentMessage',
      message: loginMessages[session.locale].emailSentMessage,
    })
  }

  openResetLink(link) {
    const key = new URL(link).searchParams.get('key')
    const record = this.#tokens.get(key)
    if (!record || this.now > record.expiresAt) return Object.freeze({status: 'expired'})
    this.#tokens.delete(key)
    return Object.freeze({status: 'ready', page: 'login-update-password.ftl', subject: record.subject})
  }

  // keycloak-js 26 adapter surface: no non-standard resetPassword method, uses createLoginUrl + PKCE.
  adapter(browser) {
    let initialized = false
    return {
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        initialized = true
        return false
      },
      async createLoginUrl(options = {}) {
        assert.equal(initialized, true)
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', realm.clients[0].clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('scope', 'openid')
        url.searchParams.set('code_challenge_method', 'S256')
        url.searchParams.set('code_challenge', 'pkce-challenge')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        return url.href
      },
      async login(options = {}) {
        const loginUrl = await this.createLoginUrl(options)
        browser.visit(loginUrl)
      },
    }
  }
}

class HeadlessBrowser {
  #keycloak
  screen = null
  visitedUrl = null

  constructor(keycloak) {
    this.#keycloak = keycloak
  }

  visit = url => {
    this.visitedUrl = url
    const parsed = new URL(url)
    if (parsed.pathname.endsWith('/protocol/openid-connect/auth')) {
      this.screen = this.#keycloak.openLogin(url)
      return
    }
    this.screen = this.#keycloak.openForgotCredentials(url)
  }

  clickForgotPassword() {
    assert.equal(this.screen?.page, 'login.ftl')
    assert.ok(this.screen.loginResetCredentialsUrl)
    this.visit(this.screen.loginResetCredentialsUrl)
  }

  submitResetEmail(email) {
    assert.equal(this.screen?.page, 'login-reset-password.ftl')
    const reply = this.#keycloak.submitResetForm(this.screen.sessionCode, email)
    this.screen = reply
    return reply
  }
}

function setupScenario() {
  const keycloak = new LocalKeycloak()
  const registered = keycloak.registerExistingUser('kayitli@example.test')
  assert.equal(keycloak.users.size, 1)
  assert.equal(keycloak.mailbox.messages.length, 0)
  return {
    keycloak,
    registered,
    unregisteredEmail: 'kayitsiz@example.test',
    client(settings = {}) {
      const browser = new HeadlessBrowser(keycloak)
      const app = new Idpass(keycloak.adapter(browser), {returnTo, navigate: browser.visit, ...settings})
      return {app, browser}
    },
  }
}

test('ID-06-A iki adresle başvuruda yanıtlar aynıdır ve kayıtlı adrese süreli bağlantı ulaşır', async () => {
  const {keycloak, registered, unregisteredEmail, client} = setupScenario()

  const first = client()
  await first.app.resetPassword()
  assert.equal(first.browser.screen.page, 'login-reset-password.ftl')
  const registeredReply = first.browser.submitResetEmail(registered.email)

  const second = client()
  await second.app.resetPassword()
  assert.equal(second.browser.screen.page, 'login-reset-password.ftl')
  const unregisteredReply = second.browser.submitResetEmail(unregisteredEmail)

  assert.deepEqual(registeredReply, unregisteredReply)
  assert.equal(registeredReply.message.includes(registered.email), false)
  assert.equal(registeredReply.message.includes(registered.subject), false)
  assert.deepEqual(first.app.state, {status: 'guest', authenticated: false})
  assert.deepEqual(second.app.state, {status: 'guest', authenticated: false})

  const delivered = keycloak.mailbox.inbox(registered.email)
  assert.equal(delivered.length, 1)
  const [mail] = delivered
  assert.equal(mail.to, registered.email)
  assert.equal(mail.from, realm.smtpServer.from)
  assert.equal(mail.expiresIn, realm.actionTokenGeneratedByUserLifespan)
  assert.ok(mail.expiresIn > 0)
  assert.match(mail.link, /\/login-actions\/action-token\?key=/)
  assert.equal('password' in mail, false)
  assert.doesNotMatch(mail.body, /parolanız:/i)

  keycloak.now += 60
  assert.deepEqual(keycloak.openResetLink(mail.link), {
    status: 'ready',
    page: 'login-update-password.ftl',
    subject: registered.subject,
  })
  assert.deepEqual(keycloak.openResetLink(mail.link), {status: 'expired'})
})

test('ID-06-B kayıtsız adresin deneme kutusuna ileti gitmez', async () => {
  const {keycloak, registered, unregisteredEmail, client} = setupScenario()

  const guest = client()
  await guest.app.resetPassword()
  const reply = guest.browser.submitResetEmail(unregisteredEmail)

  assert.equal(reply.status, 200)
  assert.equal(reply.messageKey, 'emailSentMessage')
  assert.deepEqual(keycloak.mailbox.inbox(unregisteredEmail), [])
  assert.deepEqual(keycloak.mailbox.inbox(registered.email), [])
  assert.equal(keycloak.mailbox.messages.length, 0)
})

test('Süresi dolan parola yenileme bağlantısı kullanılamaz', async () => {
  const {keycloak, registered, client} = setupScenario()
  const flow = client()
  await flow.app.resetPassword()
  flow.browser.submitResetEmail('  KAYITLI@example.test ')

  const [mail] = keycloak.mailbox.inbox(registered.email)
  assert.ok(mail)
  keycloak.now += realm.actionTokenGeneratedByUserLifespan + 1
  assert.deepEqual(keycloak.openResetLink(mail.link), {status: 'expired'})
})

test('Giriş ekranındaki Parolamı unuttum bağlantısı ve tema şablonları Keycloak akışına bağlıdır', async () => {
  assert.equal(realm.resetPasswordAllowed, true)
  assert.equal(realm.loginWithEmailAllowed, true)
  assert.equal(realm.registrationEmailAsUsername, true)
  assert.equal(realm.duplicateEmailsAllowed, false)
  assert.equal(realm.editUsernameAllowed, false)
  assert.equal(realm.actionTokenGeneratedByUserLifespan, 900)
  assert.equal(realm.smtpServer.host, 'host.docker.internal')
  assert.equal(realm.smtpServer.port, '1025')
  assert.equal(realm.smtpServer.auth, 'false')
  assert.equal(realm.smtpServer.ssl, 'false')
  assert.equal(realm.smtpServer.starttls, 'false')

  const loginTemplate = read('theme/login/login.ftl')
  assert.match(loginTemplate, /<#if realm\.resetPasswordAllowed>/)
  assert.match(loginTemplate, /href="\$\{url\.loginResetCredentialsUrl\}"[^>]*>\$\{msg\("doForgotPassword"\)\}<\/a>/)

  const resetTemplate = read('theme/login/login-reset-password.ftl')
  assert.match(resetTemplate, /form id="at-reset-password-form"[^>]*action="\$\{url\.loginAction\}" method="post"/)
  assert.match(resetTemplate, /<@field\.input name="username"/)
  assert.doesNotMatch(resetTemplate, /type="password"|<@field\.password/)

  for (const templatePath of ['theme/email/html/password-reset.ftl', 'theme/email/text/password-reset.ftl']) {
    const emailTemplate = read(templatePath)
    assert.match(emailTemplate, /(?:\blink=link\b|\$\{link\})/)
    assert.match(emailTemplate, /linkExpirationFormatter\(linkExpiration\)/)
    assert.doesNotMatch(emailTemplate, /password\b/i)
  }

  for (const lang of ['tr', 'en']) {
    assert.ok(loginMessages[lang].doForgotPassword)
    assert.ok(loginMessages[lang].emailForgotTitle)
    assert.ok(loginMessages[lang].emailSentMessage)
    assert.equal(loginMessages[lang].emailSentMessage.includes('{0}'), false)
  }

  const {keycloak, registered, client} = setupScenario()
  const viaLogin = client({locale: 'en-GB'})
  await viaLogin.app.login()
  assert.equal(viaLogin.browser.screen.page, 'login.ftl')
  assert.equal(viaLogin.browser.screen.forgotPasswordText, 'I forgot my password')
  viaLogin.browser.clickForgotPassword()
  assert.equal(viaLogin.browser.screen.page, 'login-reset-password.ftl')
  viaLogin.browser.submitResetEmail(registered.email)
  assert.equal(keycloak.mailbox.inbox(registered.email).length, 1)
})

test('Frappe bağdaştırıcısı dili aktarır ve güvensiz veya kapalı sıfırlama istekleri reddedilir', async () => {
  const {keycloak} = setupScenario()
  const browser = new HeadlessBrowser(keycloak)
  const boot = {lang: 'en_GB', user: 'Administrator', authenticated: true, returnTo: 'https://evil.invalid/'}
  const view = fromFrappe(keycloak.adapter(browser), boot, {returnTo, navigate: browser.visit})

  await view.resetPassword()
  assert.equal(new URL(browser.visitedUrl).pathname, `/realms/${realm.realm}/protocol/openid-connect/forgot-credentials`)
  assert.equal(new URL(browser.visitedUrl).searchParams.get('ui_locales'), 'en')
  assert.equal(new URL(browser.visitedUrl).searchParams.get('redirect_uri'), returnTo)
  assert.deepEqual(view.state, {status: 'guest', authenticated: false})
  view.close()

  const disabled = new Idpass({init: async () => false}, {returnTo, resetPassword: false})
  await assert.rejects(disabled.resetPassword(), {message: 'Parola sıfırlama kapalı'})

  let navigated = 0
  for (const badUrl of [
    'http://evil.example.test/realms/idpass-local/protocol/openid-connect/auth?redirect_uri=' + encodeURIComponent(returnTo),
    `${origin}/realms/idpass-local/protocol/openid-connect/token?redirect_uri=` + encodeURIComponent(returnTo),
    `${origin}/realms/idpass-local/protocol/openid-connect/auth?redirect_uri=` + encodeURIComponent('https://other.example.test/'),
  ]) {
    const app = new Idpass(
      {init: async () => false, createLoginUrl: async () => badUrl},
      {returnTo, navigate: () => { navigated++ }}
    )
    await assert.rejects(app.resetPassword(), {message: 'Kimlik işlemi tamamlanamadı'})
    assert.equal(app.state.status, 'error')
  }
  assert.equal(navigated, 0)
})
