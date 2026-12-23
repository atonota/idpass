import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, ProtectedPage} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8')
const realm = JSON.parse(read('keycloak.json'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const returnTo = 'http://localhost:5173/'
const otherReturnTo = 'https://other.example.test/'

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

function magicLinkValiditySeconds() {
  const entry = realm.authenticatorConfig?.find(item => item.alias === 'idpass-magic-link')
  assert.ok(entry, 'keycloak.json must declare idpass-magic-link config')
  const duration = Number.parseInt(entry.config['magickey.validity.duration'], 10)
  assert.ok(Number.isInteger(duration) && duration > 0)
  return duration
}

// In-memory mailbox for one isolated id-84 sandbox. No external network or SMTP traffic occurs.
class TestMailbox {
  realDelivery = false
  #messages = []

  get messages() { return [...this.#messages] }

  inbox(address) {
    const target = address.trim().toLowerCase()
    return this.#messages.filter(mail => mail.to === target)
  }

  deliver(mail) {
    assert.equal(this.realDelivery, false)
    this.#messages.push(Object.freeze({...mail}))
  }
}

// Stands in for Keycloak 26.8.2 + Cloudflight normal magiclink authenticator configured by keycloak.json.
// Passwords are never stored in any application table; accounts here can sign in without a password.
class LocalKeycloak {
  sandboxId
  mailbox = new TestMailbox()
  users = new Map()
  sessions = new Map()
  logs = []
  now = 10_000
  #clients = new Map([
    [realm.clients[0].clientId, {clientId: realm.clients[0].clientId, redirectUris: [...realm.clients[0].redirectUris]}],
    ['idpass-other', {clientId: 'idpass-other', redirectUris: [otherReturnTo]}],
  ])
  #authSessions = new Map()
  #magicLinks = new Map()
  #authCodes = new Map()
  #seq = 0

  constructor(sandboxId) {
    this.sandboxId = sandboxId
  }

  registerPasswordlessUser(email, {emailVerified = true, allowedApps = [realm.clients[0].clientId]} = {}) {
    const normalized = email.trim().toLowerCase()
    const user = Object.freeze({
      issuer,
      subject: `${this.sandboxId}-user-${++this.#seq}`,
      email: normalized,
      emailVerified,
      enabled: true,
      allowedApps: Object.freeze([...allowedApps]),
    })
    assert.equal('password' in user, false)
    this.users.set(user.subject, user)
    return user
  }

  #resolveLocale(requested) {
    return requested && realm.supportedLocales.includes(requested) ? requested : realm.defaultLocale
  }

  openAuthorize(urlString, browserId) {
    const url = new URL(urlString)
    assert.equal(url.pathname, `/realms/${realm.realm}/protocol/openid-connect/auth`)
    assert.equal(url.searchParams.get('response_type'), 'code')
    assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
    const clientId = url.searchParams.get('client_id')
    const redirectUri = url.searchParams.get('redirect_uri')
    const client = this.#clients.get(clientId)
    assert.ok(client && client.redirectUris.includes(redirectUri), 'unregistered client or redirect_uri')
    const locale = this.#resolveLocale(url.searchParams.get('ui_locales'))
    const tabId = `tab-${++this.#seq}`
    const authSessionId = `as-${++this.#seq}`
    this.#authSessions.set(authSessionId, {
      authSessionId,
      browserId,
      tabId,
      clientId,
      redirectUri,
      state: url.searchParams.get('state'),
      codeChallenge: url.searchParams.get('code_challenge'),
      locale,
      step: 'password',
      magicLinkSessionId: null,
      completed: false,
    })
    this.logs.push(`AUTH_START client=${clientId}`)
    return Object.freeze({
      status: 200,
      page: 'login.ftl',
      locale,
      authSessionId,
      tabId,
      clientId,
      tryAnotherWay: true,
    })
  }

  chooseAnotherWay(authSessionId, browserId) {
    const authSession = this.#authSessions.get(authSessionId)
    assert.ok(authSession && !authSession.completed && authSession.browserId === browserId)
    return Object.freeze({
      status: 200,
      page: 'select-authenticator.ftl',
      locale: authSession.locale,
      authSessionId,
      choices: Object.freeze([
        Object.freeze({
          id: 'auth-username-password-form',
          title: loginMessages[authSession.locale]['auth-username-password-form-display-name'],
          help: loginMessages[authSession.locale]['auth-username-password-form-help-text'],
        }),
        Object.freeze({
          id: 'magiclink',
          title: loginMessages[authSession.locale]['magiclink-display-name'],
          help: loginMessages[authSession.locale]['magiclink-help-text'],
        }),
      ]),
    })
  }

  selectAuthenticator(authSessionId, browserId, executionId) {
    const authSession = this.#authSessions.get(authSessionId)
    assert.ok(authSession && !authSession.completed && authSession.browserId === browserId)
    assert.equal(executionId, 'magiclink')
    authSession.step = 'magiclink'
    return Object.freeze({
      status: 200,
      page: 'email-login.ftl',
      locale: authSession.locale,
      authSessionId,
      header: loginMessages[authSession.locale]['magiclink-display-name'],
      help: loginMessages[authSession.locale]['magiclink-help-text'],
      hasPasswordInput: false,
    })
  }

  submitEmailLinkRequest(authSessionId, browserId, rawEmail) {
    const authSession = this.#authSessions.get(authSessionId)
    assert.ok(authSession && !authSession.completed && authSession.browserId === browserId)
    assert.equal(authSession.step, 'magiclink')
    const trimmed = String(rawEmail ?? '').trim()
    if (!trimmed) {
      return Object.freeze({
        status: 200,
        page: 'email-login.ftl',
        locale: authSession.locale,
        authSessionId,
        fieldError: loginMessages[authSession.locale]['Email cannot be empty'],
      })
    }

    const normalized = trimmed.toLowerCase()
    const user = [...this.users.values()].find(candidate => candidate.enabled && candidate.email === normalized)
    if (user) {
      const magicKey = `mk-${this.sandboxId}-${++this.#seq}-9f4c2e1a`
      const magicLinkSessionId = `mls-${++this.#seq}`
      const lifespan = magicLinkValiditySeconds()
      const validTo = this.now + lifespan
      const linkUrl = new URL(`${origin}/realms/${realm.realm}/login-actions/authenticate`)
      linkUrl.searchParams.set('execution', 'magiclink')
      linkUrl.searchParams.set('client_id', authSession.clientId)
      linkUrl.searchParams.set('tab_id', authSession.tabId)
      linkUrl.searchParams.set('magickey', magicKey)
      this.#magicLinks.set(magicLinkSessionId, {
        id: magicLinkSessionId,
        magicKey,
        validTo,
        subject: user.subject,
        clientId: authSession.clientId,
        redirectUri: authSession.redirectUri,
      })
      authSession.magicLinkSessionId = magicLinkSessionId
      authSession.subject = user.subject
      const msg = emailMessages[authSession.locale]
      const body = [
        msg.atMagicTitle,
        msg.atMagicIntro.replace('{0}', realm.realm),
        msg.atMagicBrowser,
        linkUrl.href,
        msg.atMagicExpiry,
        msg.atMagicNote,
      ].join('\n')
      this.mailbox.deliver({
        from: realm.smtpServer.from,
        to: user.email,
        subject: msg['magiclink-emailSubject'],
        link: linkUrl.href,
        clientId: authSession.clientId,
        expiresIn: lifespan,
        validTo,
        body,
      })
    }

    this.logs.push(`MAGICLINK_REQUESTED client=${authSession.clientId}`)
    return Object.freeze({
      status: 200,
      page: 'info.ftl',
      locale: authSession.locale,
      messageKey: 'magiclink-emailSentText',
      message: loginMessages[authSession.locale]['magiclink-emailSentText'],
    })
  }

  // Redeems a magic link only in the initiating browser session and only for the target client.
  redeemMagicLink(urlString, browserId, authSessionId) {
    const url = new URL(urlString)
    if (url.pathname !== `/realms/${realm.realm}/login-actions/authenticate`) {
      return Object.freeze({status: 404, page: 'error.ftl'})
    }
    const clientId = url.searchParams.get('client_id')
    const tabId = url.searchParams.get('tab_id')
    const receivedMagicKey = url.searchParams.get('magickey')
    const authSession = this.#authSessions.get(authSessionId)

    // Without the matching browser authentication session or target client, do not consume the link.
    if (!authSession || authSession.browserId !== browserId ||
        authSession.clientId !== clientId || authSession.tabId !== tabId) {
      this.logs.push('MAGICLINK_REJECTED reason=session_or_client_mismatch')
      return Object.freeze({
        status: 400,
        page: 'error.ftl',
        messageKey: 'cookieNotFoundMessage',
      })
    }

    if (authSession.completed || !authSession.magicLinkSessionId) {
      this.logs.push('MAGICLINK_REJECTED reason=already_consumed')
      return Object.freeze({
        status: 400,
        page: 'email-login.ftl',
        messageKey: 'staleCodeMessage',
      })
    }

    const record = this.#magicLinks.get(authSession.magicLinkSessionId)
    if (!record) {
      this.logs.push('MAGICLINK_REJECTED reason=missing_record')
      return Object.freeze({
        status: 400,
        page: 'email-login.ftl',
        messageKey: 'staleCodeMessage',
      })
    }

    const valid = Boolean(receivedMagicKey) &&
      record.magicKey === receivedMagicKey &&
      record.clientId === clientId &&
      record.validTo >= this.now

    if (!valid) {
      if (record.validTo < this.now) {
        this.#magicLinks.delete(record.id)
        authSession.magicLinkSessionId = null
      }
      this.logs.push('MAGICLINK_REJECTED reason=invalid_or_expired')
      return Object.freeze({
        status: 400,
        page: 'email-login.ftl',
        messageKey: 'expiredActionMessage',
      })
    }

    // First success consumes the magic link session immediately.
    this.#magicLinks.delete(record.id)
    authSession.magicLinkSessionId = null
    authSession.completed = true

    const code = `code-${this.sandboxId}-${++this.#seq}`
    this.#authCodes.set(code, {
      subject: record.subject,
      clientId: authSession.clientId,
      redirectUri: authSession.redirectUri,
      codeChallenge: authSession.codeChallenge,
      expiresAt: this.now + 60,
    })
    const callback = new URL(authSession.redirectUri)
    callback.searchParams.set('code', code)
    callback.searchParams.set('state', authSession.state)
    this.logs.push(`LOGIN client=${authSession.clientId} user=${record.subject}`)
    return Object.freeze({
      status: 302,
      location: callback.href,
    })
  }

  exchangeCode({code, clientId, redirectUri, codeVerifier}) {
    const grant = this.#authCodes.get(code)
    if (!grant) throw new Error('invalid_grant')
    // Single-use authorization code.
    this.#authCodes.delete(code)
    if (grant.clientId !== clientId || grant.redirectUri !== redirectUri ||
        grant.expiresAt < this.now || `challenge:${codeVerifier}` !== grant.codeChallenge) {
      throw new Error('invalid_grant')
    }
    const user = this.users.get(grant.subject)
    const sessionId = `sid-${this.sandboxId}-${++this.#seq}`
    this.sessions.set(sessionId, {
      sessionId,
      subject: user.subject,
      clientId,
      lastSeen: this.now,
    })
    const exp = Math.floor(Date.now() / 1000) + 300
    return {
      sessionId,
      accessToken: `at-${sessionId}`,
      tokenParsed: {
        iss: issuer,
        sub: user.subject,
        azp: clientId,
        exp,
        email_verified: user.emailVerified,
      },
      idTokenParsed: {
        iss: issuer,
        sub: user.subject,
        aud: clientId,
        azp: clientId,
        exp,
      },
    }
  }

  refreshSession(sessionId) {
    const session = this.sessions.get(sessionId)
    if (!session || this.now - session.lastSeen > realm.ssoSessionIdleTimeout) {
      this.sessions.delete(sessionId)
      throw new Error('invalid_grant')
    }
    session.lastSeen = this.now
    return true
  }

  endSession(sessionId, redirectUri, clientId) {
    const client = this.#clients.get(clientId)
    assert.ok(client && client.redirectUris.includes(redirectUri))
    this.sessions.delete(sessionId)
  }

  // Separate server-side application authorization check (distinct from authentication).
  protectedResource(sessionId, clientId) {
    const session = this.sessions.get(sessionId)
    if (!session || session.clientId !== clientId) throw new Error('401')
    const user = this.users.get(session.subject)
    if (!user?.allowedApps.includes(clientId)) throw new Error('403')
    return `Panel:${clientId}:${user.subject}`
  }

  hasPendingLink() {
    return this.#magicLinks.size > 0
  }

  adapter(browser, {clientId = realm.clients[0].clientId, appReturnTo = returnTo} = {}) {
    const server = this
    let sessionId = null
    let verifier = null
    const provider = {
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
        assert.equal(config.redirectUri, appReturnTo)
        const pendingCode = browser.consumeCallbackCode(appReturnTo)
        if (pendingCode) {
          const activeVerifier = verifier ?? browser.pkceVerifier
          if (!activeVerifier) return false
          try {
            const tokens = server.exchangeCode({
              code: pendingCode,
              clientId,
              redirectUri: appReturnTo,
              codeVerifier: activeVerifier,
            })
            sessionId = tokens.sessionId
            provider.authenticated = true
            provider.token = tokens.accessToken
            provider.tokenParsed = tokens.tokenParsed
            provider.idTokenParsed = tokens.idTokenParsed
            return true
          } catch {
            provider.clearToken()
            return false
          }
        }
        return provider.authenticated
      },
      async createLoginUrl(options = {}) {
        verifier = `pkce-${server.sandboxId}-${++server.#seq}`
        browser.pkceVerifier = verifier
        const url = new URL(`${origin}/realms/${realm.realm}/protocol/openid-connect/auth`)
        url.searchParams.set('client_id', clientId)
        url.searchParams.set('redirect_uri', options.redirectUri)
        url.searchParams.set('response_type', 'code')
        url.searchParams.set('scope', 'openid')
        url.searchParams.set('state', `st-${++server.#seq}`)
        url.searchParams.set('code_challenge_method', 'S256')
        url.searchParams.set('code_challenge', `challenge:${verifier}`)
        if (options.locale) url.searchParams.set('ui_locales', options.locale)
        if (options.prompt) url.searchParams.set('prompt', options.prompt)
        return url.href
      },
      async login(options = {}) {
        const loginUrl = await provider.createLoginUrl(options)
        browser.visit(loginUrl)
      },
      async updateToken() {
        if (!sessionId) throw new Error('no_session')
        return server.refreshSession(sessionId)
      },
      async logout(options = {}) {
        if (sessionId) server.endSession(sessionId, options.redirectUri, clientId)
        sessionId = null
        browser.currentUrl = options.redirectUri
      },
      clearToken() {
        sessionId = null
        provider.authenticated = false
        provider.token = provider.tokenParsed = provider.idTokenParsed = undefined
      },
      completeInPlaceCallback() {
        const pendingCode = browser.consumeCallbackCode(appReturnTo)
        if (!pendingCode) return false
        const activeVerifier = verifier ?? browser.pkceVerifier
        const tokens = server.exchangeCode({
          code: pendingCode,
          clientId,
          redirectUri: appReturnTo,
          codeVerifier: activeVerifier,
        })
        sessionId = tokens.sessionId
        provider.authenticated = true
        provider.token = tokens.accessToken
        provider.tokenParsed = tokens.tokenParsed
        provider.idTokenParsed = tokens.idTokenParsed
        return true
      },
      get sessionId() { return sessionId },
    }
    return provider
  }
}

class HeadlessBrowser {
  #keycloak
  #browserId
  authSessionId = null
  pkceVerifier = null
  screen = null
  currentUrl = null
  #callbackUrl = null
  #onCallback = null

  constructor(keycloak, browserId) {
    this.#keycloak = keycloak
    this.#browserId = browserId
  }

  bindAdapter(adapter, appReturnTo) {
    this.#onCallback = url => {
      if (url.startsWith(appReturnTo)) adapter.completeInPlaceCallback()
    }
  }

  visit = url => {
    this.currentUrl = url
    const parsed = new URL(url)
    if (parsed.pathname.endsWith('/protocol/openid-connect/auth')) {
      this.screen = this.#keycloak.openAuthorize(url, this.#browserId)
      this.authSessionId = this.screen.authSessionId
      return
    }
    if (parsed.pathname.endsWith('/login-actions/authenticate')) {
      const result = this.#keycloak.redeemMagicLink(url, this.#browserId, this.authSessionId)
      if (result.status === 302) {
        this.#callbackUrl = result.location
        const clean = new URL(result.location)
        clean.search = ''
        this.currentUrl = clean.href
        this.screen = Object.freeze({status: 302, returnedTo: this.currentUrl})
        this.#onCallback?.(result.location)
        return
      }
      this.screen = result
    }
  }

  chooseEmailLinkOption() {
    assert.equal(this.screen?.page, 'login.ftl')
    assert.equal(this.screen.tryAnotherWay, true)
    const selection = this.#keycloak.chooseAnotherWay(this.authSessionId, this.#browserId)
    assert.equal(selection.page, 'select-authenticator.ftl')
    assert.ok(selection.choices.some(choice => choice.id === 'magiclink'))
    this.screen = this.#keycloak.selectAuthenticator(this.authSessionId, this.#browserId, 'magiclink')
    assert.equal(this.screen.page, 'email-login.ftl')
    assert.equal(this.screen.hasPasswordInput, false)
    return this.screen
  }

  submitEmail(address) {
    assert.equal(this.screen?.page, 'email-login.ftl')
    this.screen = this.#keycloak.submitEmailLinkRequest(this.authSessionId, this.#browserId, address)
    return this.screen
  }

  lastCallbackUrl() {
    return this.#callbackUrl
  }

  preloadCallback(callbackUrl) {
    this.#callbackUrl = callbackUrl
  }

  consumeCallbackCode(expectedReturnTo) {
    if (!this.#callbackUrl) return null
    const parsed = new URL(this.#callbackUrl)
    const base = new URL(expectedReturnTo)
    if (parsed.origin !== base.origin || parsed.pathname !== base.pathname) return null
    const code = parsed.searchParams.get('code')
    this.#callbackUrl = null
    return code
  }
}

// Creates a completely isolated "id-84" sandbox so examples never share state.
function createId84Sandbox(caseName) {
  const sandboxId = `id-84-${caseName}`
  const keycloak = new LocalKeycloak(sandboxId)
  let browsers = 0
  return {
    sandboxId,
    keycloak,
    newBrowser() {
      return new HeadlessBrowser(keycloak, `${sandboxId}-browser-${++browsers}`)
    },
    createApp({clientId = realm.clients[0].clientId, appReturnTo = returnTo, browser, settings = {}} = {}) {
      const activeBrowser = browser ?? this.newBrowser()
      const adapter = keycloak.adapter(activeBrowser, {clientId, appReturnTo})
      activeBrowser.bindAdapter(adapter, appReturnTo)
      const app = new Idpass(adapter, {returnTo: appReturnTo, navigate: activeBrowser.visit, ...settings})
      const page = new ProtectedPage(app, async () => keycloak.protectedResource(adapter.sessionId, clientId))
      return {app, adapter, browser: activeBrowser, page}
    },
  }
}

test('ID-84-A geçerli tek kullanımlık bağlantıyla kayıtlı uygulamaya dönülür', async () => {
  const space = createId84Sandbox('a')
  const ayse = space.keycloak.registerPasswordlessUser('ayse.id84a@example.test')
  const client = space.createApp()
  const seenStates = []
  client.app.subscribe(state => seenStates.push(state))

  await client.app.login()
  client.browser.chooseEmailLinkOption()
  const reply = client.browser.submitEmail(ayse.email)

  assert.equal(reply.status, 200)
  assert.equal(reply.messageKey, 'magiclink-emailSentText')
  assert.equal(space.keycloak.hasPendingLink(), true)
  const [mail] = space.keycloak.mailbox.inbox(ayse.email)
  assert.ok(mail)
  assert.equal(mail.clientId, 'idpass-local')
  assert.equal(mail.expiresIn, 300)
  assert.equal('password' in mail, false)

  const magicKey = new URL(mail.link).searchParams.get('magickey')
  assert.ok(magicKey)

  await client.app.openEmailLink(mail.link)

  assert.equal(space.keycloak.hasPendingLink(), false, 'ilk başarıda bağlantı tüketilmeli')
  assert.equal(client.browser.currentUrl, returnTo, 'kayıtlı uygulamaya dönülmeli')
  assert.deepEqual(client.app.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(client.app.identity, {issuer, subject: ayse.subject})
  assert.equal(space.keycloak.sessions.size, 1)
  assert.equal(await client.page.open(), `Panel:idpass-local:${ayse.subject}`)

  for (const state of seenStates) {
    assert.deepEqual(Object.keys(state), ['status', 'authenticated'])
  }
  const serialized = JSON.stringify({seenStates, logs: space.keycloak.logs, state: client.app.state})
  assert.equal(serialized.includes(magicKey), false)
  assert.equal(serialized.includes(client.adapter.token), false)
  client.app.close()
})

test('ID-84-B ikinci kullanımda yeni oturum üretilmez', async () => {
  const space = createId84Sandbox('b')
  assert.equal(space.keycloak.users.size, 0, 'ID-84-A ile hiçbir durum paylaşılmaz')
  const mehmet = space.keycloak.registerPasswordlessUser('mehmet.id84b@example.test')
  const first = space.createApp()

  await first.app.login()
  first.browser.chooseEmailLinkOption()
  first.browser.submitEmail(mehmet.email)
  const [mail] = space.keycloak.mailbox.inbox(mehmet.email)
  assert.ok(mail)

  // First use succeeds and consumes the link.
  await first.app.openEmailLink(mail.link)
  const firstCallback = first.browser.lastCallbackUrl()
  const firstTicket = first.app.ticket()
  assert.equal(first.app.state.authenticated, true)
  assert.equal(space.keycloak.sessions.size, 1)
  assert.equal(space.keycloak.hasPendingLink(), false)

  // Second use on the same client instance is refused without creating a new session.
  await assert.rejects(first.app.openEmailLink(mail.link), {message: 'Bağlantı daha önce kullanıldı'})
  assert.equal(space.keycloak.sessions.size, 1)
  assert.equal(first.app.ticket(), firstTicket)

  // After sign-out, opening the consumed link in a fresh client instance produces no new session.
  await first.app.logout()
  assert.equal(space.keycloak.sessions.size, 0)

  const second = space.createApp({browser: first.browser})
  await second.app.openEmailLink(mail.link)
  assert.deepEqual(second.app.state, {status: 'guest', authenticated: false})
  assert.equal(second.app.identity, null)
  assert.equal(second.app.ticket(), undefined)
  assert.equal(space.keycloak.sessions.size, 0)
  assert.notEqual(second.browser.currentUrl, returnTo)

  // Replaying the callback authorization code from the first use also produces no session.
  const replayBrowser = space.newBrowser()
  replayBrowser.pkceVerifier = first.browser.pkceVerifier
  replayBrowser.preloadCallback(firstCallback)
  const replayed = space.createApp({browser: replayBrowser})
  assert.deepEqual(await replayed.app.start(), {status: 'guest', authenticated: false})
  assert.equal(replayed.app.identity, null)
  assert.equal(space.keycloak.sessions.size, 0)

  first.app.close()
  second.app.close()
  replayed.app.close()
})

test('Eşzamanlı çift tıklamada bağlantı yalnız bir kez kullanılır', async () => {
  const space = createId84Sandbox('concurrent')
  const user = space.keycloak.registerPasswordlessUser('cift@example.test')
  const client = space.createApp()

  await client.app.login()
  client.browser.chooseEmailLinkOption()
  client.browser.submitEmail(user.email)
  const [mail] = space.keycloak.mailbox.inbox(user.email)

  const [firstResult, secondResult] = await Promise.allSettled([
    client.app.openEmailLink(mail.link),
    client.app.openEmailLink(mail.link),
  ])
  assert.equal(firstResult.status, 'fulfilled')
  assert.equal(secondResult.status, 'rejected')
  assert.equal(secondResult.reason?.message, 'Bağlantı daha önce kullanıldı')
  assert.equal(space.keycloak.sessions.size, 1)
  client.app.close()
})

test('Bağlantı hedef uygulamayla ve başlatan tarayıcı oturumuyla sınırlandırılır, giriş ile yetki ayrı denetlenir', async () => {
  const space = createId84Sandbox('scope')
  const user = space.keycloak.registerPasswordlessUser('hedef@example.test', {allowedApps: ['idpass-local']})
  const target = space.createApp({clientId: 'idpass-local', appReturnTo: returnTo})
  const otherApp = space.createApp({clientId: 'idpass-other', appReturnTo: otherReturnTo})

  await target.app.login()
  target.browser.chooseEmailLinkOption()
  target.browser.submitEmail(user.email)
  const [mail] = space.keycloak.mailbox.inbox(user.email)

  // Another application cannot use a link issued for idpass-local, and the link stays unconsumed.
  await assert.rejects(otherApp.app.openEmailLink(mail.link), {message: 'Geçersiz giriş bağlantısı'})
  assert.equal(otherApp.app.state.authenticated, false)
  assert.equal(space.keycloak.hasPendingLink(), true)

  // Tampering client_id inside the link is rejected by both client and server without consuming the link.
  const tampered = new URL(mail.link)
  tampered.searchParams.set('client_id', 'idpass-other')
  await assert.rejects(target.app.openEmailLink(tampered.href), {message: 'Geçersiz giriş bağlantısı'})
  await otherApp.app.openEmailLink(tampered.href)
  assert.equal(otherApp.app.state.authenticated, false)
  assert.equal(space.keycloak.sessions.size, 0)
  assert.equal(space.keycloak.hasPendingLink(), true)

  // A preview bot or another browser without the initiating auth session cannot consume or redeem the link.
  const stranger = space.createApp({clientId: 'idpass-local', appReturnTo: returnTo})
  await stranger.app.openEmailLink(mail.link)
  assert.equal(stranger.app.state.authenticated, false)
  assert.equal(space.keycloak.sessions.size, 0)
  assert.equal(space.keycloak.hasPendingLink(), true)

  // The initiating target application still completes its first valid use.
  await target.app.openEmailLink(mail.link)
  assert.equal(target.app.state.authenticated, true)
  assert.equal(target.browser.currentUrl, returnTo)

  // Separate app permission check: signing in to idpass-other does not grant app authorization if not allowed.
  await otherApp.app.login()
  otherApp.browser.chooseEmailLinkOption()
  otherApp.browser.submitEmail(user.email)
  const [, secondMail] = space.keycloak.mailbox.inbox(user.email)
  await otherApp.app.openEmailLink(secondMail.link)
  assert.equal(otherApp.app.state.authenticated, true)
  await assert.rejects(otherApp.page.open(), /403/)

  target.app.close()
  otherApp.app.close()
  stranger.app.close()
})

test('Süresi dolan bağlantı ve kayıtsız adres başvurusu oturum üretmez', async () => {
  const space = createId84Sandbox('expiry')
  const registered = space.keycloak.registerPasswordlessUser('sureli@example.test')

  const unknownFlow = space.createApp()
  await unknownFlow.app.login()
  unknownFlow.browser.chooseEmailLinkOption()
  const unknownReply = unknownFlow.browser.submitEmail('kayitsiz@example.test')

  const knownFlow = space.createApp()
  await knownFlow.app.login()
  knownFlow.browser.chooseEmailLinkOption()
  const knownReply = knownFlow.browser.submitEmail(registered.email)

  assert.deepEqual(unknownReply, knownReply)
  assert.equal(space.keycloak.mailbox.inbox('kayitsiz@example.test').length, 0)
  const [mail] = space.keycloak.mailbox.inbox(registered.email)
  assert.ok(mail)

  space.keycloak.now += magicLinkValiditySeconds() + 1
  await knownFlow.app.openEmailLink(mail.link)
  assert.deepEqual(knownFlow.app.state, {status: 'guest', authenticated: false})
  assert.equal(knownFlow.app.identity, null)
  assert.equal(space.keycloak.sessions.size, 0)
  assert.notEqual(knownFlow.browser.currentUrl, returnTo)

  unknownFlow.app.close()
  knownFlow.app.close()
})

test('Keycloak akışı, eklenti imajı ve tema şablonları parolasız bağlantıya bağlıdır', () => {
  assert.equal(realm.browserFlow, 'idpass browser')
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const executions = [...flows.values()].flatMap(flow => flow.authenticationExecutions)
  const magicExecutions = executions.filter(step => step.authenticator === 'magiclink')
  assert.equal(magicExecutions.length, 1)
  assert.equal(magicExecutions[0].requirement, 'REQUIRED')
  assert.equal(magicExecutions[0].authenticatorConfig, 'idpass-magic-link')
  assert.equal(executions.some(step => step.authenticator === 'magiclink-continuation'), false)

  const magicFlow = realm.authenticationFlows.find(flow => flow.authenticationExecutions.includes(magicExecutions[0]))
  const followUp = magicFlow.authenticationExecutions.find(step => step.priority > magicExecutions[0].priority)
  assert.equal(followUp?.authenticatorFlow, true)
  assert.equal(followUp?.requirement, 'CONDITIONAL')
  const otpSteps = flows.get(followUp.flowAlias).authenticationExecutions.map(step => step.authenticator)
  assert.deepEqual(otpSteps, ['conditional-user-configured', 'auth-otp-form'])
  assert.ok(magicLinkValiditySeconds() <= 300)

  const dockerfile = read('Dockerfile')
  assert.match(dockerfile, /ARG MAGICLINK_COMMIT=7b4ee949a39a7ee953987162479ae1da2c57c3cb/)
  assert.match(dockerfile, /ADD --checksum=sha256:[0-9a-f]{64}\s+\\\n\s+https:\/\/github\.com\/cloudflightio\/keycloak-magic-link\/archive/)
  assert.match(dockerfile, /--spi-realm-restapi-extension--magiclink-login--enabled=false/)
  assert.match(dockerfile, /--spi-authenticator--magiclink-continuation--enabled=false/)

  const emailLoginTemplate = read('theme/login/email-login.ftl')
  assert.match(emailLoginTemplate, /form id="at-email-login-form"[^>]*action="\$\{url\.loginAction\}" method="post"/)
  assert.match(emailLoginTemplate, /<@field\.input name="username"/)
  assert.doesNotMatch(emailLoginTemplate, /type="password"|<@field\.password/)

  for (const templatePath of ['theme/email/html/magiclink-email.ftl', 'theme/email/text/magiclink-email.ftl']) {
    const template = read(templatePath)
    assert.match(template, /(?:\blink=link\b|\$\{link\})/)
    assert.doesNotMatch(template, /password\b/i)
  }
  for (const lang of ['tr', 'en']) {
    assert.ok(loginMessages[lang]['magiclink-display-name'])
    assert.ok(loginMessages[lang]['magiclink-help-text'])
    assert.ok(loginMessages[lang]['magiclink-emailSentText'])
    assert.ok(emailMessages[lang]['magiclink-emailSubject'])
  }
})

test('Frappe bağdaştırıcısı dili aktarır, kapalı veya güvensiz bağlantılar gizli veri sızdırmadan reddedilir', async () => {
  const space = createId84Sandbox('frappe')
  const user = space.keycloak.registerPasswordlessUser('english@example.test')
  const browser = space.newBrowser()
  const adapter = space.keycloak.adapter(browser)
  browser.bindAdapter(adapter, returnTo)
  const boot = {lang: 'en_GB', user: 'Administrator', authenticated: true, returnTo: 'https://evil.invalid/'}
  const app = fromFrappe(adapter, boot, {returnTo, navigate: browser.visit})

  await app.login()
  const emailScreen = browser.chooseEmailLinkOption()
  assert.equal(emailScreen.locale, 'en')
  assert.equal(emailScreen.header, 'Email link')
  const sent = browser.submitEmail(user.email)
  assert.equal(sent.locale, 'en')
  const [mail] = space.keycloak.mailbox.inbox(user.email)
  assert.equal(mail.subject, 'Your sign-in link')
  await app.openEmailLink(mail.link)
  assert.equal(app.state.authenticated, true)
  app.close()

  const disabled = new Idpass(
    {authServerUrl: origin, realm: realm.realm, clientId: 'idpass-local', init: async () => false},
    {returnTo, emailLink: false}
  )
  await assert.rejects(disabled.openEmailLink(mail.link), {message: 'E-posta bağlantısı kapalı'})

  let navigated = 0
  const secretKey = 'gizli-anahtar-84'
  const guard = new Idpass(
    {authServerUrl: origin, realm: realm.realm, clientId: 'idpass-local', init: async () => false},
    {returnTo, navigate: () => { navigated++ }}
  )
  for (const badLink of [
    `http://evil.example.test/realms/idpass-local/login-actions/authenticate?client_id=idpass-local&magickey=${secretKey}`,
    `${origin}/realms/other-realm/login-actions/authenticate?client_id=idpass-local&magickey=${secretKey}`,
    `${origin}/realms/idpass-local/magiclink-login?client_id=idpass-local&magickey=${secretKey}`,
    `${origin}/realms/idpass-local/login-actions/authenticate?client_id=idpass-local&magickey=%20`,
    `http://user:pass@localhost:8080/realms/idpass-local/login-actions/authenticate?client_id=idpass-local&magickey=${secretKey}`,
    `${origin}/realms/idpass-local/login-actions/authenticate?client_id=idpass-local&magickey=${secretKey}#frag`,
  ]) {
    await assert.rejects(guard.openEmailLink(badLink), error => {
      assert.equal(error.message.includes(secretKey), false)
      return error.message === 'Geçersiz giriş bağlantısı'
    })
  }
  assert.equal(navigated, 0)
  guard.close()
})
