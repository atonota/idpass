import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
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

function hashCredential(subject, secret) {
  return createHash('sha256').update(`${subject}:${secret}`).digest('hex')
}

// In-memory test mailbox; real external SMTP delivery stays disabled.
class TestMailbox {
  realDelivery = false
  #messages = []

  inbox(address) {
    const target = address.trim().toLowerCase()
    return this.#messages.filter(mail => mail.to === target)
  }

  deliver(mail) {
    assert.equal(this.realDelivery, false)
    this.#messages.push(Object.freeze({...mail}))
  }
}

// Models Keycloak 26.8 OIDC SSO sessions, password renewal, and the idpass-session-reset event listener.
class LocalKeycloak {
  mailbox = new TestMailbox()
  events = []
  now = 1_000
  #users = new Map()
  #credentials = new Map()
  #userSessions = new Map()
  #accessTokens = new Map()
  #authFlows = new Map()
  #actionTokens = new Map()
  #seq = 0

  registerVerifiedUser(email, initialPassword) {
    const normalized = email.trim().toLowerCase()
    const user = Object.freeze({
      issuer,
      subject: 'user-' + (++this.#seq),
      email: normalized,
      emailVerified: true,
      enabled: true,
    })
    this.#users.set(user.subject, user)
    this.#credentials.set(user.subject, hashCredential(user.subject, initialPassword))
    return user
  }

  activeSessionCount(subject) {
    let count = 0
    for (const session of this.#userSessions.values()) {
      if (session.subject === subject) count++
    }
    return count
  }

  isTokenActive(accessToken) {
    const sessionId = this.#accessTokens.get(accessToken)
    if (!sessionId) return false
    const session = this.#userSessions.get(sessionId)
    if (!session) return false
    if (this.now - session.lastSeen > realm.ssoSessionIdleTimeout) return false
    return {issuer, subject: session.subject}
  }

  openLogin(urlString) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    assert.equal(url.searchParams.get('client_id'), clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const flowId = 'auth-' + (++this.#seq)
    const prompt = url.searchParams.get('prompt') ?? undefined
    const locale = url.searchParams.get('ui_locales') ?? realm.defaultLocale
    this.#authFlows.set(flowId, {type: 'login', prompt, locale})
    return Object.freeze({page: 'login.ftl', flowId, prompt, locale})
  }

  submitLogin(flowId, email, password) {
    const flow = this.#authFlows.get(flowId)
    assert.equal(flow?.type, 'login')
    const normalized = String(email ?? '').trim().toLowerCase()
    const user = [...this.#users.values()].find(candidate => candidate.enabled && candidate.email === normalized)
    if (!user || this.#credentials.get(user.subject) !== hashCredential(user.subject, String(password ?? ''))) {
      this.#recordEvent({type: 'LOGIN_ERROR', userId: user?.subject ?? null, error: 'invalid_user_credentials'})
      return Object.freeze({status: 'denied', page: 'login.ftl'})
    }
    this.#authFlows.delete(flowId)
    const sessionId = 'sso-' + (++this.#seq)
    this.#userSessions.set(sessionId, {sessionId, subject: user.subject, lastSeen: this.now})
    const tokens = this.#issueTokens(sessionId, user)
    this.#recordEvent({type: 'LOGIN', userId: user.subject, sessionId, error: null})
    return Object.freeze({status: 'authenticated', tokens})
  }

  openForgotCredentials(urlString) {
    assert.equal(realm.resetPasswordAllowed, true)
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/forgot-credentials`)
    assert.equal(url.searchParams.get('client_id'), clientId)
    assert.equal(url.searchParams.get('redirect_uri'), returnTo)
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const flowId = 'reset-req-' + (++this.#seq)
    this.#authFlows.set(flowId, {type: 'reset-request'})
    return Object.freeze({page: 'login-reset-password.ftl', flowId})
  }

  submitResetEmail(flowId, submittedAddress) {
    const flow = this.#authFlows.get(flowId)
    assert.equal(flow?.type, 'reset-request')
    this.#authFlows.delete(flowId)
    const normalized = String(submittedAddress ?? '').trim().toLowerCase()
    const user = [...this.#users.values()].find(candidate => candidate.enabled && candidate.email === normalized)
    if (user) {
      const key = 'act-' + (++this.#seq)
      const expiresAt = this.now + realm.actionTokenGeneratedByUserLifespan
      const link = `${origin}/realms/${realm.realm}/login-actions/action-token?key=${key}&client_id=${encodeURIComponent(clientId)}`
      this.#actionTokens.set(key, {subject: user.subject, expiresAt})
      this.mailbox.deliver({from: realm.smtpServer.from, to: user.email, link, expiresAt})
    }
    return Object.freeze({page: 'login.ftl', messageKey: 'emailSentMessage'})
  }

  openResetLink(link) {
    const key = new URL(link).searchParams.get('key')
    const token = this.#actionTokens.get(key)
    if (!token || this.now > token.expiresAt) {
      this.#recordEvent({type: 'RESET_PASSWORD_ERROR', userId: token?.subject ?? null, error: 'expired_code'})
      return Object.freeze({status: 'expired'})
    }
    this.#actionTokens.delete(key)
    const resetAuthSessionId = 'reset-auth-' + (++this.#seq)
    this.#authFlows.set(resetAuthSessionId, {type: 'update-password', subject: token.subject, resetAuthSessionId})
    return Object.freeze({
      status: 'ready',
      page: 'login-update-password.ftl',
      resetAuthSessionId,
    })
  }

  submitNewPassword(resetAuthSessionId, passwordNew, passwordConfirm) {
    const flow = this.#authFlows.get(resetAuthSessionId)
    assert.equal(flow?.type, 'update-password')
    const next = String(passwordNew ?? '')
    const confirm = String(passwordConfirm ?? '')
    if (!next) {
      this.#recordEvent({type: 'UPDATE_PASSWORD_ERROR', userId: flow.subject, error: 'password_missing'})
      return Object.freeze({status: 'invalid', page: 'login-update-password.ftl', error: 'missingPasswordMessage'})
    }
    if (next !== confirm) {
      this.#recordEvent({type: 'UPDATE_PASSWORD_ERROR', userId: flow.subject, error: 'password_confirm_error'})
      return Object.freeze({status: 'invalid', page: 'login-update-password.ftl', error: 'notMatchPasswordMessage'})
    }

    this.#authFlows.delete(resetAuthSessionId)
    this.#credentials.set(flow.subject, hashCredential(flow.subject, next))
    this.#onEvent({
      type: 'UPDATE_CREDENTIAL',
      userId: flow.subject,
      sessionId: flow.resetAuthSessionId,
      error: null,
      details: Object.freeze({credential_type: 'password'}),
    })
    return Object.freeze({status: 'updated', page: 'login.ftl'})
  }

  #onEvent(event) {
    this.#recordEvent(event)
    if (!Array.isArray(realm.eventsListeners) || !realm.eventsListeners.includes('idpass-session-reset')) {
      return
    }
    if (event.error !== null) return
    const isPasswordRenewal = event.type === 'UPDATE_PASSWORD' ||
      (event.type === 'UPDATE_CREDENTIAL' && event.details?.credential_type === 'password')
    if (!isPasswordRenewal || !event.userId) return

    for (const [sessionId, session] of [...this.#userSessions.entries()]) {
      if (session.subject === event.userId && sessionId !== event.sessionId) {
        this.#terminateSession(sessionId)
      }
    }
  }

  #terminateSession(sessionId) {
    this.#userSessions.delete(sessionId)
    for (const [token, ownerSession] of [...this.#accessTokens.entries()]) {
      if (ownerSession === sessionId) this.#accessTokens.delete(token)
    }
  }

  #recordEvent(event) {
    // Public event log never records passwords, action tokens, or session tokens.
    this.events.push(Object.freeze({
      type: event.type,
      userId: event.userId,
      error: event.error ?? null,
      details: event.details ?? null,
    }))
  }

  #issueTokens(sessionId, user) {
    const accessToken = 'tok-' + (++this.#seq)
    this.#accessTokens.set(accessToken, sessionId)
    const exp = Math.floor(Date.now() / 1000) + 300
    const tokenParsed = {
      iss: issuer,
      sub: user.subject,
      azp: clientId,
      exp,
      email_verified: user.emailVerified,
    }
    const idTokenParsed = {
      iss: issuer,
      sub: user.subject,
      aud: clientId,
      azp: clientId,
      exp,
    }
    return {sessionId, accessToken, tokenParsed, idTokenParsed}
  }

  adapter(browser) {
    const server = this
    let currentSessionId
    const client = {
      authServerUrl: origin,
      realm: realm.realm,
      clientId,
      authenticated: false,
      token: undefined,
      tokenParsed: undefined,
      idTokenParsed: undefined,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        return client.authenticated
      },
      async createLoginUrl(options = {}) {
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('scope', 'openid')
        url.searchParams.set('code_challenge_method', 'S256')
        url.searchParams.set('code_challenge', 'pkce-challenge')
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        if (options.prompt) url.searchParams.set('prompt', options.prompt)
        return url.href
      },
      async login(options = {}) {
        browser.recordLogin(options)
        const loginUrl = await client.createLoginUrl(options)
        browser.visit(loginUrl)
      },
      async logout() {
        if (currentSessionId) server.#terminateSession(currentSessionId)
        currentSessionId = undefined
      },
      async updateToken(minValidity) {
        const session = currentSessionId ? server.#userSessions.get(currentSessionId) : undefined
        const user = session ? server.#users.get(session.subject) : undefined
        if (!client.authenticated || !session || !user || server.now - session.lastSeen > realm.ssoSessionIdleTimeout) {
          client.onAuthRefreshError?.()
          throw new Error('invalid_grant')
        }
        if (minValidity >= 0 && session.lastSeen + 300 - server.now > minValidity) return false
        session.lastSeen = server.now
        const refreshed = server.#issueTokens(currentSessionId, user)
        client.token = refreshed.accessToken
        client.tokenParsed = refreshed.tokenParsed
        client.idTokenParsed = refreshed.idTokenParsed
        return true
      },
      clearToken() {
        const wasAuthenticated = client.authenticated
        currentSessionId = undefined
        client.authenticated = false
        client.token = undefined
        client.tokenParsed = undefined
        client.idTokenParsed = undefined
        if (wasAuthenticated) client.onAuthLogout?.()
      },
      applyLogin(tokens) {
        currentSessionId = tokens.sessionId
        client.authenticated = true
        client.token = tokens.accessToken
        client.tokenParsed = tokens.tokenParsed
        client.idTokenParsed = tokens.idTokenParsed
      },
    }
    return client
  }
}

// Application backend owns company packages and authorization independently of Keycloak sign-in.
class ApplicationBackend {
  #keycloak
  #packages = new Map()

  constructor(keycloak) {
    this.#keycloak = keycloak
  }

  grantWorkspace({issuer: userIssuer, subject}, plan) {
    this.#packages.set(`${userIssuer}|${subject}`, plan)
  }

  protectedDashboard(accessToken) {
    const verified = this.#keycloak.isTokenActive(accessToken)
    if (!verified) throw new Error('401')
    const plan = this.#packages.get(`${verified.issuer}|${verified.subject}`)
    if (!plan) throw new Error('403')
    return `Panel:${verified.subject}:${plan}`
  }
}

class HeadlessBrowser {
  #keycloak
  screen = null
  visitedUrl = null
  loginRequests = []

  constructor(keycloak) {
    this.#keycloak = keycloak
  }

  recordLogin(options) {
    this.loginRequests.push({...options})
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

  completeSignIn(adapter, email, password) {
    assert.equal(this.screen?.page, 'login.ftl')
    const result = this.#keycloak.submitLogin(this.screen.flowId, email, password)
    if (result.status !== 'authenticated') {
      this.screen = result
      return false
    }
    adapter.applyLogin(result.tokens)
    this.screen = null
    return true
  }

  submitResetEmail(email) {
    assert.equal(this.screen?.page, 'login-reset-password.ftl')
    this.screen = this.#keycloak.submitResetEmail(this.screen.flowId, email)
    return this.screen
  }
}

function createDevice(keycloak, backend, {boot, locale} = {}) {
  const browser = new HeadlessBrowser(keycloak)
  const adapter = keycloak.adapter(browser)
  const auth = boot
    ? fromFrappe(adapter, boot, {returnTo, navigate: browser.visit})
    : new Idpass(adapter, {returnTo, locale, navigate: browser.visit})
  const page = new ProtectedPage(auth, async () => backend.protectedDashboard(adapter.token))
  return {
    browser,
    adapter,
    auth,
    page,
    async signInAndOpen(email, password) {
      assert.equal(await page.open(), null)
      assert.equal(browser.completeSignIn(adapter, email, password), true)
      await auth.login()
      return page.open()
    },
  }
}

function setupTwoAccounts() {
  const keycloak = new LocalKeycloak()
  const backend = new ApplicationBackend(keycloak)
  const ayse = keycloak.registerVerifiedUser('ayse@example.test', 'Eski-Parola-1!')
  const mehmet = keycloak.registerVerifiedUser('mehmet@example.test', 'Mehmet-Parola-1!')
  backend.grantWorkspace(ayse, 'kurumsal')
  backend.grantWorkspace(mehmet, 'standart')
  return {keycloak, backend, ayse, mehmet}
}

async function renewPasswordViaEmail(keycloak, backend, email, newPassword) {
  const recovery = createDevice(keycloak, backend)
  await recovery.auth.resetPassword()
  assert.equal(recovery.browser.screen?.page, 'login-reset-password.ftl')
  recovery.browser.submitResetEmail(email)
  const mail = keycloak.mailbox.inbox(email).at(-1)
  assert.ok(mail, 'reset link must reach the registered inbox')
  const screen = keycloak.openResetLink(mail.link)
  assert.equal(screen.status, 'ready')
  assert.equal(screen.page, 'login-update-password.ftl')
  const outcome = keycloak.submitNewPassword(screen.resetAuthSessionId, newPassword, newPassword)
  assert.equal(outcome.status, 'updated')
  recovery.auth.close()
}

test('ID-08-A Parolayı yenileyip ikinci cihazın oturumunu kontrol edin', async () => {
  const {keycloak, backend, ayse, mehmet} = setupTwoAccounts()
  const first = createDevice(keycloak, backend)
  const second = createDevice(keycloak, backend)
  const other = createDevice(keycloak, backend)

  assert.equal(await first.signInAndOpen(ayse.email, 'Eski-Parola-1!'), `Panel:${ayse.subject}:kurumsal`)
  assert.equal(await second.signInAndOpen(ayse.email, 'Eski-Parola-1!'), `Panel:${ayse.subject}:kurumsal`)
  assert.equal(await other.signInAndOpen(mehmet.email, 'Mehmet-Parola-1!'), `Panel:${mehmet.subject}:standart`)
  assert.equal(keycloak.activeSessionCount(ayse.subject), 2)
  assert.equal(keycloak.activeSessionCount(mehmet.subject), 1)

  const secondHistory = []
  second.page.subscribe(content => secondHistory.push(content))
  const redirectsBefore = second.browser.loginRequests.length

  await renewPasswordViaEmail(keycloak, backend, ayse.email, 'Yeni-Parola-2!')
  assert.equal(keycloak.activeSessionCount(ayse.subject), 0)

  // İkinci cihazdan korunan sayfayı tekrar isteyin: içerik temizlenir ve yeni giriş istenir.
  assert.equal(await second.page.open(), null)
  assert.equal(second.page.content, null)
  assert.deepEqual(secondHistory, [`Panel:${ayse.subject}:kurumsal`, null])
  assert.equal(second.adapter.authenticated, false)
  assert.equal(second.adapter.token, undefined)
  assert.equal(second.auth.identity, null)
  assert.equal(second.auth.ticket(), undefined)
  assert.equal(second.browser.loginRequests.length, redirectsBefore + 1)
  assert.deepEqual(second.browser.loginRequests.at(-1), {redirectUri: returnTo, prompt: 'login'})
  assert.equal(new URL(second.browser.visitedUrl).searchParams.get('prompt'), 'login')
  await assert.rejects(second.auth.authorize(), {message: 'Yeniden giriş gerekli'})
  await assert.rejects(second.auth.refresh(), {message: 'Yeniden giriş gerekli'})

  // İlk cihazın önceki oturumu da kapanmıştır.
  assert.equal(await first.page.open(), null)
  assert.equal(first.page.content, null)
  assert.deepEqual(first.browser.loginRequests.at(-1), {redirectUri: returnTo, prompt: 'login'})

  // Eski parolayla giriş reddedilir; yeni parolayla ikinci cihaz tekrar oturum açabilir.
  assert.equal(second.browser.completeSignIn(second.adapter, ayse.email, 'Eski-Parola-1!'), false)
  second.browser.visit(await second.adapter.createLoginUrl({redirectUri: returnTo, prompt: 'login'}))
  assert.equal(second.browser.completeSignIn(second.adapter, ayse.email, 'Yeni-Parola-2!'), true)
  await second.auth.login()
  assert.deepEqual(second.auth.identity, {issuer, subject: ayse.subject})
  assert.equal(await second.page.open(), `Panel:${ayse.subject}:kurumsal`)

  first.auth.close()
  second.auth.close()
  other.auth.close()
})

test('ID-08-B Farklı hesaptaki oturumu yenileyin', async () => {
  const {keycloak, backend, ayse, mehmet} = setupTwoAccounts()
  const first = createDevice(keycloak, backend)
  const second = createDevice(keycloak, backend)
  const other = createDevice(keycloak, backend, {boot: {lang: 'tr_TR', user: 'ignored'}})

  await first.signInAndOpen(ayse.email, 'Eski-Parola-1!')
  await second.signInAndOpen(ayse.email, 'Eski-Parola-1!')
  assert.equal(await other.signInAndOpen(mehmet.email, 'Mehmet-Parola-1!'), `Panel:${mehmet.subject}:standart`)

  const otherTicket = other.auth.ticket()
  const otherLoginsBefore = other.browser.loginRequests.length

  await renewPasswordViaEmail(keycloak, backend, ayse.email, 'Yeni-Parola-2!')

  assert.equal(keycloak.activeSessionCount(mehmet.subject), 1)
  keycloak.now += 60
  assert.deepEqual(await other.auth.refresh(), {status: 'authenticated', authenticated: true})
  assert.deepEqual(await other.auth.authorize(), {status: 'authenticated', authenticated: true})
  assert.equal(other.auth.isCurrent(otherTicket), true)
  assert.deepEqual(other.auth.identity, {issuer, subject: mehmet.subject})
  assert.equal(await other.page.open(), `Panel:${mehmet.subject}:standart`)
  assert.equal(other.browser.loginRequests.length, otherLoginsBefore)

  first.auth.close()
  second.auth.close()
  other.auth.close()
})

test('Başarısız parola yenilemede geçerli oturumlar kapanmaz', async () => {
  const {keycloak, backend, ayse} = setupTwoAccounts()
  const first = createDevice(keycloak, backend)
  const second = createDevice(keycloak, backend)

  await first.signInAndOpen(ayse.email, 'Eski-Parola-1!')
  await second.signInAndOpen(ayse.email, 'Eski-Parola-1!')
  const firstTicket = first.auth.ticket()
  const secondTicket = second.auth.ticket()

  // 1. Yalnız sıfırlama bağlantısı istemek açık oturumları kapatmaz.
  const recovery = createDevice(keycloak, backend)
  await recovery.auth.resetPassword()
  recovery.browser.submitResetEmail(ayse.email)
  assert.equal(keycloak.activeSessionCount(ayse.subject), 2)

  // 2. Boş veya eşleşmeyen yeni parola gönderimi oturumları kapatmaz.
  const firstMail = keycloak.mailbox.inbox(ayse.email).at(-1)
  const form = keycloak.openResetLink(firstMail.link)
  assert.equal(form.status, 'ready')
  assert.equal(keycloak.submitNewPassword(form.resetAuthSessionId, '', '').status, 'invalid')
  assert.equal(keycloak.submitNewPassword(form.resetAuthSessionId, 'Yeni-1!', 'Farkli-2!').status, 'invalid')
  assert.equal(keycloak.activeSessionCount(ayse.subject), 2)

  // 3. Süresi dolmuş bağlantı da mevcut oturumları etkilemez.
  const secondRecovery = createDevice(keycloak, backend)
  await secondRecovery.auth.resetPassword()
  secondRecovery.browser.submitResetEmail(ayse.email)
  const secondMail = keycloak.mailbox.inbox(ayse.email).at(-1)
  keycloak.now += 120
  assert.equal(await first.page.open(), `Panel:${ayse.subject}:kurumsal`)
  assert.equal(await second.page.open(), `Panel:${ayse.subject}:kurumsal`)
  keycloak.now += realm.actionTokenGeneratedByUserLifespan
  assert.equal(keycloak.openResetLink(secondMail.link).status, 'expired')

  assert.equal(first.auth.isCurrent(firstTicket), true)
  assert.equal(second.auth.isCurrent(secondTicket), true)

  recovery.auth.close()
  secondRecovery.auth.close()
  first.auth.close()
  second.auth.close()
})

test('Giriş ile uygulama yetkisi ayrıdır ve günlüklere gizli veri yazılmaz', async () => {
  const keycloak = new LocalKeycloak()
  const backend = new ApplicationBackend(keycloak)
  const unentitled = keycloak.registerVerifiedUser('yetkisiz@example.test', 'Gizli-Parola-9!')
  const device = createDevice(keycloak, backend)
  const seenStates = []
  device.auth.subscribe(state => seenStates.push(state))

  await device.page.open()
  assert.equal(device.browser.completeSignIn(device.adapter, unentitled.email, 'Gizli-Parola-9!'), true)
  await device.auth.login()

  assert.deepEqual(device.auth.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(device.auth.identity, {issuer, subject: unentitled.subject})
  await assert.rejects(device.page.open(), /403/)
  assert.equal(device.auth.state.authenticated, true)

  await renewPasswordViaEmail(keycloak, backend, unentitled.email, 'Yeni-Gizli-Parola-8!')
  const serialized = JSON.stringify({seenStates, events: keycloak.events})
  for (const secret of ['Gizli-Parola-9!', 'Yeni-Gizli-Parola-8!', 'tok-', 'act-']) {
    assert.equal(serialized.includes(secret), false, `leaked ${secret}`)
  }
  device.auth.close()
})

test('Keycloak ayarları, tema şablonu ve olay dinleyicisi eklentisi parola yenilemeye bağlıdır', () => {
  assert.equal(realm.resetPasswordAllowed, true)
  assert.ok(Array.isArray(realm.eventsListeners))
  assert.ok(realm.eventsListeners.includes('jboss-logging'))
  assert.ok(realm.eventsListeners.includes('idpass-session-reset'))

  const updateTemplate = read('theme/login/login-update-password.ftl')
  assert.match(updateTemplate, /name="password-new"/)
  assert.match(updateTemplate, /name="password-confirm"/)
  assert.doesNotMatch(updateTemplate, /<@passwordCommons\.logoutOtherSessions|name="logout-sessions"/)

  const spiService = read('spi/META-INF/services/org.keycloak.events.EventListenerProviderFactory').trim()
  assert.equal(spiService, 'com.atonota.idpass.SessionResetEventListenerProviderFactory')

  const providerSource = read('spi/com/atonota/idpass/SessionResetEventListenerProvider.java')
  assert.match(providerSource, /EventType\.UPDATE_PASSWORD/)
  assert.match(providerSource, /EventType\.UPDATE_CREDENTIAL/)
  assert.match(providerSource, /AuthenticationManager\.backchannelLogout/)
  assert.doesNotMatch(providerSource, /Logger|System\.out|System\.err|printStackTrace/)

  const dockerfile = read('Dockerfile')
  assert.match(dockerfile, /\/spi\/build\.sh \/kc-jars \/providers/)
  assert.match(dockerfile, /COPY --from=styles .*\/providers\/idpass-session-reset\.jar \/opt\/keycloak\/providers\/idpass-session-reset\.jar/)
})
