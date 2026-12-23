import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {
  Idpass,
  ProtectedPage,
  SessionStoreGuard,
  SessionStoreUnavailable,
  SessionVerification,
  ThemeCatalog,
} from '@atonota/idpass'
import {NoReadyServer, ReadyServers} from '@atonota/idpass/servers'

const REALM_CONFIG = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const IDLE_TIMEOUT_SECONDS = REALM_CONFIG.ssoSessionIdleTimeout
const ORIGIN = 'http://localhost:8080'
const TRIAL_REALM = 'id-123'
const ISSUER = `${ORIGIN}/realms/${TRIAL_REALM}`

// Application-owned company package and registration rules, strictly separated from Keycloak sign-in.
class CompanyPackagePolicy {
  #registrationAllowed
  #packages = new Map()

  constructor({registrationAllowed = true, grants = []} = {}) {
    this.#registrationAllowed = registrationAllowed
    for (const {issuer, subject, packages} of grants) {
      this.#packages.set(`${issuer}\0${subject}`, new Set(packages))
    }
  }

  get registrationAllowed() {
    return this.#registrationAllowed
  }

  allows(identity, requiredPackage) {
    if (!identity || typeof identity.issuer !== 'string' || typeof identity.subject !== 'string') {
      return false
    }
    return this.#packages.get(`${identity.issuer}\0${identity.subject}`)?.has(requiredPackage) === true
  }
}

// Isolated in-memory session repository backing one Keycloak trial space.
// Can simulate temporary outage (connection lost / unknown session status) and store data loss.
class Id123SessionStore extends EventTarget {
  #available = true
  #records = new Map()

  get available() {
    return this.#available
  }

  save(sessionId, record) {
    this.#assertAvailable()
    this.#records.set(sessionId, {...record})
  }

  read(sessionId) {
    this.#assertAvailable()
    const found = this.#records.get(sessionId)
    return found ? {...found} : null
  }

  touch(sessionId, nowSeconds, refreshToken) {
    this.#assertAvailable()
    const record = this.#records.get(sessionId)
    if (!record) return null
    record.lastSeen = nowSeconds
    record.refreshToken = refreshToken
    return {...record}
  }

  delete(sessionId) {
    this.#assertAvailable()
    this.#records.delete(sessionId)
  }

  loseConnection() {
    this.#available = false
    this.dispatchEvent(new Event('unavailable'))
  }

  recover({preserveRecords = true} = {}) {
    if (!preserveRecords) this.#records.clear()
    this.#available = true
    this.dispatchEvent(new Event('ready'))
  }

  #assertAvailable() {
    if (!this.#available) {
      throw Object.assign(new Error('Keycloak session store unreachable at ispn-cache:57800'), {
        status: 503,
        error: 'temporarily_unavailable',
        code: 'ECONNREFUSED',
      })
    }
  }
}

// Isolated Keycloak 26 OIDC + PKCE stand-in for one "id-123" trial example.
// Only Keycloak verifies hashed passwords; application code never receives credentials.
class Id123KeycloakTrial {
  #clock
  #store
  #clientId
  #returnTo
  #usersByEmail = new Map()
  #pendingPrompt = null
  #seq = 0
  redirects = []
  refreshChecks = []

  constructor({clock, store, clientId, returnTo}) {
    this.#clock = clock
    this.#store = store
    this.#clientId = clientId
    this.#returnTo = returnTo
  }

  #digest(subject, password) {
    return createHash('sha256').update(`${TRIAL_REALM}:${subject}:${password}`).digest('hex')
  }

  registerUser({subject, email, password, name}) {
    const normalized = email.trim().toLowerCase()
    this.#usersByEmail.set(normalized, {
      subject,
      email: normalized,
      name,
      passwordDigest: this.#digest(subject, password),
    })
    return Object.freeze({issuer: ISSUER, subject})
  }

  get pendingPrompt() {
    return this.#pendingPrompt?.request ?? null
  }

  completeLogin({email, password}) {
    assert.ok(this.#pendingPrompt, 'bekleyen Keycloak giriş yönlendirmesi yok')
    const prompt = this.#pendingPrompt
    const user = this.#usersByEmail.get(String(email).trim().toLowerCase())
    if (!user || user.passwordDigest !== this.#digest(user.subject, password)) {
      throw new Error('invalid_credentials')
    }
    this.#pendingPrompt = null
    prompt.resolve(user)
  }

  createAdapter() {
    const server = this

    const issueTokens = (adapter, user, sessionId, authTime) => {
      const nowSeconds = Math.floor(server.#clock.now() / 1000)
      const exp = nowSeconds + 300
      const step = ++server.#seq
      const accessToken = `kc-access-secret-${step}`
      const refreshToken = `kc-refresh-secret-${step}`
      adapter.authenticated = true
      adapter.token = accessToken
      adapter.refreshToken = refreshToken
      adapter.tokenParsed = {
        iss: ISSUER,
        sub: user.subject,
        azp: server.#clientId,
        sid: sessionId,
        iat: nowSeconds,
        exp,
        auth_time: authTime,
        name: user.name,
        email: user.email,
        email_verified: true,
      }
      adapter.idTokenParsed = {
        iss: ISSUER,
        sub: user.subject,
        aud: server.#clientId,
        azp: server.#clientId,
        sid: sessionId,
        iat: nowSeconds,
        exp,
        auth_time: authTime,
        name: user.name,
        email: user.email,
        email_verified: true,
      }
      adapter.refreshTokenParsed = {
        iss: ISSUER,
        sub: user.subject,
        azp: server.#clientId,
        sid: sessionId,
        exp: nowSeconds + IDLE_TIMEOUT_SECONDS,
      }
      return refreshToken
    }

    const adapter = {
      authServerUrl: ORIGIN,
      realm: TRIAL_REALM,
      clientId: server.#clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, server.#returnTo)
        return false
      },
      async login(options = {}) {
        for (const forbidden of ['password', 'passcode', 'secret', 'code', 'otp', 'username']) {
          assert.equal(forbidden in options, false, `login options must never include ${forbidden}`)
        }
        assert.equal(options.redirectUri, server.#returnTo)
        const request = Object.freeze({
          redirectUri: options.redirectUri,
          prompt: options.prompt ?? null,
          scope: options.scope ?? 'openid',
        })
        server.redirects.push(request)
        const gate = Promise.withResolvers()
        server.#pendingPrompt = {request, resolve: gate.resolve, reject: gate.reject}
        const user = await gate.promise
        const nowSeconds = Math.floor(server.#clock.now() / 1000)
        const sessionId = `kc-sid-secret-${++server.#seq}`
        const refreshToken = issueTokens(adapter, user, sessionId, nowSeconds)
        server.#store.save(sessionId, {
          subject: user.subject,
          email: user.email,
          name: user.name,
          authTime: nowSeconds,
          lastSeen: nowSeconds,
          refreshToken,
        })
      },
      async updateToken(minValidity = 30) {
        const nowSeconds = Math.floor(server.#clock.now() / 1000)
        server.refreshChecks.push({minValidity, at: nowSeconds})
        if (!adapter.authenticated || !adapter.refreshToken) {
          adapter.clearToken()
          adapter.onAuthRefreshError?.()
          throw Object.assign(new Error('Failed to refresh token'), {
            status: 400,
            error: 'invalid_grant',
          })
        }
        if (minValidity >= 0 && adapter.tokenParsed.exp - nowSeconds > minValidity) {
          return false
        }
        const sessionId = adapter.refreshTokenParsed?.sid
        let stored
        try {
          stored = server.#store.read(sessionId)
        } catch (storeOutage) {
          // Like keycloak-js 26 on HTTP 503: fires onAuthRefreshError without clearing refreshToken.
          adapter.onAuthRefreshError?.()
          throw Object.assign(new Error('Failed to refresh token'), {
            response: {status: storeOutage.status ?? 503},
            cause: storeOutage,
          })
        }
        if (!stored ||
            stored.refreshToken !== adapter.refreshToken ||
            nowSeconds - stored.lastSeen > IDLE_TIMEOUT_SECONDS) {
          adapter.clearToken()
          adapter.onAuthRefreshError?.()
          throw Object.assign(new Error('Session not active'), {
            status: 400,
            error: 'invalid_grant',
          })
        }
        const nextRefresh = issueTokens(
          adapter,
          {subject: stored.subject, email: stored.email, name: stored.name},
          sessionId,
          stored.authTime,
        )
        server.#store.touch(sessionId, nowSeconds, nextRefresh)
        return true
      },
      async logout() {
        const sid = adapter.refreshTokenParsed?.sid ?? adapter.tokenParsed?.sid
        if (sid && server.#store.available) server.#store.delete(sid)
      },
      clearToken() {
        const hadToken = Boolean(adapter.token)
        adapter.authenticated = false
        adapter.token = undefined
        adapter.refreshToken = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
        adapter.refreshTokenParsed = undefined
        if (hadToken) adapter.onAuthLogout?.()
      },
    }
    return adapter
  }
}

function openId123Space({
  clientId,
  returnTo,
  watchStore = false,
  companyPolicy = new CompanyPackagePolicy(),
  requiredPackage = 'kurumsal-panel',
} = {}) {
  let nowMs = 1_735_000_000_000
  const clock = {
    now: () => nowMs,
    advanceSeconds(seconds) { nowMs += seconds * 1000 },
  }
  const store = new Id123SessionStore()
  const keycloak = new Id123KeycloakTrial({clock, store, clientId, returnTo})
  const adapter = keycloak.createAdapter()
  const auth = new Idpass(adapter, {
    returnTo,
    registration: companyPolicy.registrationAllowed,
    profile: {name: true},
    scopes: {
      profile: {required: true},
      email: {required: false},
    },
    sessionStore: watchStore ? store : undefined,
    clock,
    now: clock.now,
    tabs: false,
  })
  const guard = new SessionStoreGuard(auth, {
    store: watchStore ? store : undefined,
    authorize: identity => companyPolicy.allows(identity, requiredPackage),
  })
  return {clock, store, keycloak, adapter, auth, guard, companyPolicy}
}

async function captureConsole(run) {
  const lines = []
  const methods = ['log', 'info', 'warn', 'error', 'debug']
  const saved = Object.fromEntries(methods.map(name => [name, console[name]]))
  for (const name of methods) {
    console[name] = (...args) => lines.push(args.map(String).join(' '))
  }
  try {
    await run(lines)
  } finally {
    for (const name of methods) console[name] = saved[name]
  }
}

test('id-123.test.mjs#bir: ID-123-A depo geri geldiğinde etkin kullanıcı doğrulanınca erişim açılır', async () => {
  assert.equal('frappe' in globalThis, false)

  const passwordOnlyInKeycloak = 'Etkin-Kullanici-123A-Gizli!'
  const space = openId123Space({
    clientId: 'id-123-client-a',
    returnTo: 'https://app-a.id-123.example.test/',
    companyPolicy: new CompanyPackagePolicy({
      registrationAllowed: true,
      grants: [{issuer: ISSUER, subject: 'u-id123-etkin', packages: ['kurumsal-panel']}],
    }),
  })
  const expectedIdentity = space.keycloak.registerUser({
    subject: 'u-id123-etkin',
    email: 'etkin@id-123.example.test',
    password: passwordOnlyInKeycloak,
    name: 'Etkin Kullanıcı',
  })

  // Headless UI exposes identical session state to distinct visual clients.
  const webView = space.auth.view(ThemeCatalog.DEFAULT.get('light'))
  const mobileShellView = space.auth.view(ThemeCatalog.DEFAULT.get('dark'))
  const transitions = []
  space.auth.subscribe(state => transitions.push(state.status))

  let protectedLoads = 0
  const page = new ProtectedPage(space.auth, async () => {
    protectedLoads++
    return `Rapor #${protectedLoads}`
  })

  await captureConsole(async logs => {
    // 1. Keycloak yönlendirmesiyle giriş tamamlanır ve korunan erişim açılır.
    const signIn = webView.login()
    await new Promise(resolve => setImmediate(resolve))
    space.keycloak.completeLogin({email: 'etkin@id-123.example.test', password: passwordOnlyInKeycloak})
    await signIn

    assert.deepEqual(space.auth.identity, expectedIdentity)
    const initialTicket = space.auth.ticket()
    assert.notEqual(initialTicket, undefined)
    assert.equal(await page.open(), 'Rapor #1')
    assert.equal(page.content, 'Rapor #1')

    // 2. Oturum deposu geçici olarak kaybolur: istemci güvenli durur, ancak oturumu kalıcı olarak silmez.
    space.clock.advanceSeconds(45)
    space.store.loseConnection()

    await assert.rejects(
      space.guard.run(async () => 'yetkisiz-calismamali'),
      error => error instanceof SessionStoreUnavailable && error.code === 'SESSION_STORE_UNAVAILABLE',
    )

    assert.deepEqual(space.auth.state, {
      status: 'unavailable',
      authenticated: false,
      reason: 'temporarily-unavailable',
      relogin: false,
    })
    assert.equal(webView.state.status, 'unavailable')
    assert.equal(mobileShellView.state.authenticated, false)
    assert.equal(space.auth.identity, null)
    assert.equal(space.auth.sharedData(), null)
    assert.equal(space.auth.profile, null)
    assert.equal(space.auth.ticket(), undefined)
    assert.equal(space.auth.isCurrent(initialTicket), false)
    assert.equal(page.content, null, 'depo kaybında açık korunan içerik ekrandan temizlenmeli')
    assert.match(space.auth.notice, /yanıt vermiyor/)
    assert.doesNotMatch(space.auth.notice, /ispn-cache|57800|ECONNREFUSED/)

    // 3. Oturum deposu geri gelir; etkin kullanıcının oturumu depoda yaşamaktadır.
    space.clock.advanceSeconds(30)
    space.store.recover({preserveRecords: true})

    // Depo dönünce yeniden denetlenir ve doğrulanınca parolasız erişim yeniden açılır.
    const reportContent = await page.open()
    assert.equal(reportContent, 'Rapor #2')
    assert.equal(page.content, 'Rapor #2')

    const guardedResult = await space.guard.run(async ({identity, ticket}) => ({
      owner: identity.subject,
      issuer: identity.issuer,
      validTicket: space.auth.isCurrent(ticket),
    }))

    assert.deepEqual(guardedResult, {
      owner: 'u-id123-etkin',
      issuer: ISSUER,
      validTicket: true,
    })
    assert.equal(space.auth.state.status, 'authenticated')
    assert.equal(space.auth.state.authenticated, true)
    assert.equal(webView.state.authenticated, true)
    assert.equal(mobileShellView.state.authenticated, true)
    assert.deepEqual(space.auth.identity, expectedIdentity)
    assert.deepEqual(space.auth.profile, {name: 'Etkin Kullanıcı'})
    assert.deepEqual(space.auth.sharedData(), {name: 'Etkin Kullanıcı', email: 'etkin@id-123.example.test'})
    assert.notEqual(space.auth.ticket(), undefined)
    assert.notEqual(space.auth.ticket(), initialTicket)
    assert.equal(space.keycloak.redirects.length, 1, 'etkin kullanıcıdan yeniden parola istenmemeli')
    assert.deepEqual(transitions.slice(-2), ['unavailable', 'authenticated'])

    const serialized = JSON.stringify({
      logs,
      state: space.auth.state,
      notice: space.auth.notice,
      webModel: webView.model,
      mobileModel: mobileShellView.model,
    })
    for (const secret of [passwordOnlyInKeycloak, 'kc-access-secret-', 'kc-refresh-secret-', 'kc-sid-secret-']) {
      assert.equal(serialized.includes(secret), false, `gizli veri sızmamalı: ${secret}`)
    }
  })

  page.close()
  space.guard.close()
  webView.close()
  mobileShellView.close()
  space.auth.close()
})

test('id-123.test.mjs#iki: ID-123-B durumu bilinmeyen oturumda doğrulanmamış erişim tanınmaz', async () => {
  const passwordOnlyInKeycloak = 'Bilinmeyen-Oturum-123B-Gizli!'
  const space = openId123Space({
    clientId: 'id-123-client-b',
    returnTo: 'https://app-b.id-123.example.test/',
    companyPolicy: new CompanyPackagePolicy({
      registrationAllowed: true,
      grants: [{issuer: ISSUER, subject: 'u-id123-bilinmeyen', packages: ['kurumsal-panel']}],
    }),
  })
  space.keycloak.registerUser({
    subject: 'u-id123-bilinmeyen',
    email: 'bilinmeyen@id-123.example.test',
    password: passwordOnlyInKeycloak,
    name: 'Bilinmeyen Oturum Kullanıcısı',
  })

  const view = space.auth.view('dark')
  let protectedExecutions = 0
  const page = new ProtectedPage(space.auth, async () => {
    protectedExecutions++
    return 'gizli-veri'
  })

  await captureConsole(async logs => {
    const signIn = space.auth.login()
    await new Promise(resolve => setImmediate(resolve))
    space.keycloak.completeLogin({
      email: 'bilinmeyen@id-123.example.test',
      password: passwordOnlyInKeycloak,
    })
    await signIn

    assert.equal(await page.open(), 'gizli-veri')
    assert.equal(protectedExecutions, 1)

    // Yerel erişim belirtecinin süresi henüz dolmamıştır (10 sn < 300 sn), ancak oturum deposu kaybolur.
    space.clock.advanceSeconds(10)
    assert.ok(space.adapter.tokenParsed.exp > Math.floor(space.clock.now() / 1000))
    space.store.loseConnection()

    // Durumu bilinmeyen oturumla hiçbir korunan eylem veya görünüm erişim tanıyamaz.
    await assert.rejects(page.open(), SessionStoreUnavailable)
    assert.equal(page.content, null)
    assert.equal(protectedExecutions, 1)

    await assert.rejects(space.auth.authorize(), SessionStoreUnavailable)
    await assert.rejects(view.authorize(), SessionStoreUnavailable)
    await assert.rejects(space.auth.recheckSession(), SessionStoreUnavailable)
    await assert.rejects(
      space.guard.run(async () => { protectedExecutions++ }),
      SessionStoreUnavailable,
    )

    // refresh() çağrısı bile yerel belirtecin kalan süresine güvenmez; sunucuya zorunlu denetim (-1) gönderir.
    const checksBeforeRefresh = space.keycloak.refreshChecks.length
    await assert.rejects(space.auth.refresh(), SessionStoreUnavailable)
    assert.equal(space.keycloak.refreshChecks.length, checksBeforeRefresh + 1)
    assert.equal(space.keycloak.refreshChecks.at(-1).minValidity, -1)

    assert.equal(space.auth.state.status, 'unavailable')
    assert.equal(space.auth.state.authenticated, false)
    assert.equal(view.state.authenticated, false)
    assert.equal(space.auth.identity, null)
    assert.equal(space.auth.sharedData(), null)
    assert.equal(space.auth.profile, null)
    assert.equal(space.auth.ticket(), undefined)
    assert.equal(protectedExecutions, 1)

    // Depo boş olarak (oturum kaydı kaybolmuş / doğrulanamaz halde) geri döndüğünde yeniden denetim
    // doğrulama hatasını geçici kesintiden ayırır, yerel anahtarları siler ve erişimi kapalı tutar.
    space.store.recover({preserveRecords: false})

    await assert.rejects(space.auth.recheckSession(), {message: 'Yeniden giriş gerekli'})
    assert.deepEqual(space.auth.state, {
      status: 'expired',
      authenticated: false,
      reason: 'session-expired',
      relogin: true,
    })
    assert.equal(space.adapter.authenticated, false)
    assert.equal(space.adapter.token, undefined)
    assert.equal(space.adapter.refreshToken, undefined)
    assert.equal(space.auth.identity, null)
    assert.equal(page.content, null)

    await assert.rejects(
      space.guard.run(async () => { protectedExecutions++ }),
      {message: 'Yeniden giriş gerekli'},
    )
    assert.equal(protectedExecutions, 1)

    const serialized = JSON.stringify({logs, state: space.auth.state, viewModel: view.model})
    for (const secret of [passwordOnlyInKeycloak, 'kc-access-secret-', 'kc-refresh-secret-', 'kc-sid-secret-']) {
      assert.equal(serialized.includes(secret), false)
    }
  })

  page.close()
  space.guard.close()
  view.close()
  space.auth.close()
})

test('ID-123 depo bildirimiyle otomatik yeniden denetim, ReadyServers hazırlık denetimi ve ayrı uygulama yetkisi çalışır', async () => {
  const secretPassword = 'Otomatik-Toparlanma-123!'
  const space = openId123Space({
    clientId: 'id-123-watch',
    returnTo: 'https://watch.id-123.example.test/',
    watchStore: true,
    companyPolicy: new CompanyPackagePolicy({
      registrationAllowed: false,
      grants: [{issuer: ISSUER, subject: 'u-id123-watch', packages: ['temel-paket']}],
    }),
    requiredPackage: 'ust-paket',
  })
  const identity = space.keycloak.registerUser({
    subject: 'u-id123-watch',
    email: 'watch@id-123.example.test',
    password: secretPassword,
    name: 'İzlenen Kullanıcı',
  })

  // Uygulama kayıt iznini kapalı tutarsa arayüz kayıt sunmaz.
  await assert.rejects(space.auth.register(), {message: 'Kayıt kapalı'})

  const login = space.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  space.keycloak.completeLogin({email: 'watch@id-123.example.test', password: secretPassword})
  await login
  assert.equal(space.auth.state.status, 'authenticated')

  // Oturum deposu kaybı olayı geldiğinde istemci anında güvenli durur.
  space.store.loseConnection()
  assert.equal(space.auth.state.status, 'unavailable')
  assert.equal(space.auth.state.authenticated, false)
  assert.equal(space.auth.identity, null)

  // Oturum deposu hazır olayı geldiğinde otomatik yeniden denetim çalışır ve kimliği doğrular.
  space.store.recover({preserveRecords: true})
  await new Promise(resolve => setImmediate(resolve))
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(space.auth.state.status, 'authenticated')
  assert.deepEqual(space.auth.identity, identity)

  // Giriş doğrulanmış olsa bile şirketin uygulama paketi yetkisi ayrı denetlenir.
  let ran = false
  await assert.rejects(
    space.guard.run(async () => { ran = true }),
    {code: 'FORBIDDEN'},
  )
  assert.equal(ran, false)

  // ReadyServers tüm düğümleri DOWN gördüğünde de geçici kesinti olarak sınıflandırılır.
  assert.equal(SessionVerification.isTemporaryOutage(new NoReadyServer()), true)
  const readyServers = new ReadyServers(
    [{url: ORIGIN, health: `${ORIGIN}/health/ready`}],
    {fetch: async () => new Response(JSON.stringify({status: 'DOWN'}), {status: 503})},
  )
  await assert.rejects(readyServers.pick(), NoReadyServer)

  // Doğrulama hatası sınıflandırması geçici kesintiden kesin olarak ayrılır.
  for (const outage of [
    {status: 503},
    {response: {status: 502}},
    {error: 'temporarily_unavailable'},
    {error: 'server_error'},
    Object.assign(new Error('connect ECONNREFUSED'), {code: 'ECONNREFUSED'}),
    new TypeError('fetch failed'),
  ]) {
    assert.deepEqual(SessionVerification.classify(outage), {kind: 'outage', retryable: true})
  }
  for (const authFailure of [
    {status: 400, error: 'invalid_grant'},
    {status: 401},
    {status: 403},
    {error: 'session_expired'},
    new Error('Session not active'),
    null,
  ]) {
    assert.deepEqual(SessionVerification.classify(authFailure), {kind: 'auth', retryable: false})
  }

  // Arayüz ve koruyucu sınıflar parola veya kimlik bilgisi kabul etmez.
  const view = space.auth.view('light')
  await assert.rejects(space.auth.recheckSession('gizli'), TypeError)
  await assert.rejects(view.recheckSession('gizli'), TypeError)
  await assert.rejects(space.guard.verify({password: 'gizli'}), TypeError)
  await assert.rejects(space.guard.run(async () => {}, {token: 'gizli'}), TypeError)

  // keycloak.json referans ayarları korunur.
  assert.equal(REALM_CONFIG.ssoSessionIdleTimeout, 300)
  const localClient = REALM_CONFIG.clients.find(item => item.clientId === 'idpass-local')
  assert.equal(localClient.publicClient, true)
  assert.equal(localClient.directAccessGrantsEnabled, false)
  assert.equal(localClient.implicitFlowEnabled, false)
  assert.equal(localClient.attributes['pkce.code.challenge.method'], 'S256')

  view.close()
  space.guard.close()
  space.auth.close()
})

test('ID-123 kesinti sırasında çıkış yapılması veya farklı kimlikle yanıt gelmesi erişimi açmaz', async () => {
  // 1. Kesinti sırasında kullanıcı çıkış yaparsa depo dönse bile oturum yeniden açılmaz.
  const logoutPassword = 'Cikis-Kesinti-123!'
  const first = openId123Space({
    clientId: 'id-123-logout',
    returnTo: 'https://logout.id-123.example.test/',
  })
  first.keycloak.registerUser({
    subject: 'u-id123-logout',
    email: 'logout@id-123.example.test',
    password: logoutPassword,
    name: 'Çıkış Kullanıcısı',
  })

  const login1 = first.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  first.keycloak.completeLogin({email: 'logout@id-123.example.test', password: logoutPassword})
  await login1

  first.store.loseConnection()
  await assert.rejects(first.auth.authorize(), SessionStoreUnavailable)
  assert.equal(first.auth.state.status, 'unavailable')

  await first.auth.logout()
  assert.equal(first.auth.state.status, 'guest')
  first.store.recover({preserveRecords: true})
  await assert.rejects(first.auth.recheckSession(), {message: 'Giriş gerekli'})
  assert.equal(first.auth.state.authenticated, false)
  first.guard.close()
  first.auth.close()

  // 2. Depo döndüğünde yenilenen yanıt farklı bir kullanıcı numarasına aitse reddedilir.
  let online = true
  let returnedSubject = 'u-beklenen'
  const customAdapter = {
    authServerUrl: ORIGIN,
    realm: TRIAL_REALM,
    clientId: 'id-123-mismatch',
    authenticated: true,
    token: 't-1',
    tokenParsed: {
      iss: ISSUER,
      sub: 'u-beklenen',
      azp: 'id-123-mismatch',
      exp: Math.floor(Date.now() / 1000) + 300,
      email_verified: true,
    },
    async init() { return true },
    async updateToken() {
      if (!online) throw Object.assign(new Error('store down'), {status: 503})
      customAdapter.token = 't-2'
      customAdapter.tokenParsed = {
        iss: ISSUER,
        sub: returnedSubject,
        azp: 'id-123-mismatch',
        exp: Math.floor(Date.now() / 1000) + 300,
        email_verified: true,
      }
      return true
    },
    clearToken() {
      customAdapter.authenticated = false
      customAdapter.token = undefined
      customAdapter.tokenParsed = undefined
    },
  }
  const mismatchAuth = new Idpass(customAdapter, {
    returnTo: 'https://mismatch.id-123.example.test/',
    tabs: false,
  })
  await mismatchAuth.start()
  assert.equal(mismatchAuth.state.authenticated, true)

  online = false
  await assert.rejects(mismatchAuth.authorize(), SessionStoreUnavailable)
  assert.equal(mismatchAuth.state.status, 'unavailable')

  online = true
  returnedSubject = 'u-baska-hesap'
  await assert.rejects(mismatchAuth.recheckSession(), {message: 'Giriş gerekli'})
  assert.equal(mismatchAuth.state.status, 'rejected')
  assert.equal(mismatchAuth.state.authenticated, false)
  assert.equal(mismatchAuth.identity, null)
  assert.equal(customAdapter.authenticated, false)
  mismatchAuth.close()
})
