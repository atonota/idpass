import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {
  AuthView,
  BrowserExtension,
  Idpass,
  OrganizationPolicy,
  ProtectedPage,
  SensitiveActionGuard,
  ThemeCatalog,
} from '@atonota/idpass'
import {DesktopLogin} from '@atonota/idpass/desktop'
import {fromFrappe, themeFromFrappe} from '@atonota/idpass/frappe'

const realmConfig = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const ORIGIN = 'http://localhost:8080'

const resolvePlaceholder = value => typeof value === 'string'
  ? value.replace(/\$\{(?!vault\.)[A-Z0-9_]+:([^}]*)\}/g, (_, fallback) => fallback)
  : value

// Application-owned package and registration policy, kept strictly separate from Keycloak authentication.
class CompanyPackagePolicy {
  #registrationAllowed
  #grants = new Map()

  constructor({registrationAllowed = false, grants = []} = {}) {
    this.#registrationAllowed = registrationAllowed
    for (const {issuer, subject, packages} of grants) {
      this.#grants.set(`${issuer}\0${subject}`, new Set(packages))
    }
  }

  get registrationAllowed() {
    return this.#registrationAllowed
  }

  allows(identity, packageName) {
    if (!identity || typeof identity.issuer !== 'string' || typeof identity.subject !== 'string') {
      return false
    }
    return this.#grants.get(`${identity.issuer}\0${identity.subject}`)?.has(packageName) === true
  }
}

// Isolated in-memory Keycloak 26 + corporate OIDC provider trial stand-in for "id-103".
// Reads passMaxAge, auth_time and organization mappers directly from keycloak.json.
// Passwords live solely inside the identity provider as salted digests; application code never holds a copy.
class Id103ProviderTrial {
  #clock
  #realmName
  #issuer
  #usersByEmail = new Map()
  #usersBySubject = new Map()
  #ssoSession = null
  #upstreamCorporateSession = null
  #pendingPrompt = null
  #seq = 0
  #ignoreMaxAge = false
  #omitAuthTime = false
  keycloakRequests = []
  corporateProviderRequests = []
  promptsOpened = 0

  constructor({clock, realmName, ignoreMaxAge = false, omitAuthTime = false}) {
    this.#clock = clock
    this.#realmName = realmName
    this.#issuer = `${ORIGIN}/realms/${realmName}`
    this.#ignoreMaxAge = ignoreMaxAge
    this.#omitAuthTime = omitAuthTime

    this.microsoftProvider = realmConfig.identityProviders.find(idp => idp.alias === 'microsoft')
    assert.ok(this.microsoftProvider, 'keycloak.json microsoft sağlayıcısını tanımlamalı')
    this.microsoftConfig = Object.fromEntries(
      Object.entries(this.microsoftProvider.config).map(([key, val]) => [key, resolvePlaceholder(val)]),
    )
    this.tenant = this.microsoftConfig.issuer.match(/^https:\/\/login\.microsoftonline\.com\/([^/]+)\/v2\.0$/)?.[1]
    assert.ok(this.tenant, 'kurumsal kiracı kimliği çözümlenmeli')

    const baseClient = realmConfig.clients.find(client => client.clientId === 'idpass-local')
    this.mappers = new Map((baseClient?.protocolMappers ?? []).map(mapper => [mapper.name, mapper]))
  }

  get issuer() {
    return this.#issuer
  }

  get pendingPrompt() {
    return this.#pendingPrompt?.request ?? null
  }

  #digest(subject, password) {
    return createHash('sha256').update(`${this.#realmName}:${subject}:${password}`).digest('hex')
  }

  registerMember({subject, email, password, organization = this.tenant, brokered = true}) {
    const normalizedEmail = email.trim().toLowerCase()
    const record = {
      subject,
      email: normalizedEmail,
      passwordDigest: this.#digest(subject, password),
      organization,
      provider: brokered ? 'microsoft' : undefined,
    }
    this.#usersByEmail.set(normalizedEmail, record)
    this.#usersBySubject.set(subject, record)
    return Object.freeze({
      issuer: this.#issuer,
      subject,
      ...(brokered ? {provider: 'microsoft', organization} : {}),
    })
  }

  completePrompt({email, password}) {
    assert.ok(this.#pendingPrompt, 'bekleyen yeniden doğrulama ekranı açık değil')
    const pending = this.#pendingPrompt
    const member = this.#usersByEmail.get(String(email).trim().toLowerCase())
    if (!member || member.passwordDigest !== this.#digest(member.subject, password)) {
      throw new Error('invalid_credentials')
    }
    const authTime = Math.floor(this.#clock.now() / 1000)
    const sid = this.#ssoSession?.subject === member.subject
      ? this.#ssoSession.sid
      : `sso-${this.#realmName}-${++this.#seq}`
    this.#ssoSession = {
      sid,
      subject: member.subject,
      authTime,
      lastSeen: authTime,
    }
    if (pending.request.idpHint === 'microsoft') {
      this.#upstreamCorporateSession = {
        subject: member.subject,
        organization: member.organization,
        authTime,
      }
    }
    this.#pendingPrompt = null
    pending.resolve({member, sid, authTime})
  }

  cancelPrompt() {
    assert.ok(this.#pendingPrompt, 'bekleyen doğrulama ekranı yok')
    const pending = this.#pendingPrompt
    this.#pendingPrompt = null
    pending.reject({error: 'access_denied', error_description: 'User cancelled reauthentication'})
  }

  createAdapter({clientId, returnTo}) {
    const server = this
    let adapterSession = null

    const mintTokens = ({member, sid, authTime}) => {
      const nowSeconds = Math.floor(server.#clock.now() / 1000)
      const exp = nowSeconds + 300
      const rawToken = `kc-secret-token-${server.#realmName}-${++server.#seq}`
      adapterSession = {subject: member.subject, sid, authTime}

      const authTimeClaim = server.#omitAuthTime ? {} : {auth_time: authTime}
      const orgMapper = server.mappers.get('organization')?.config['claim.name'] ?? 'idp_tenant'
      const idpMapper = server.mappers.get('identity provider')?.config['claim.name'] ?? 'identity_provider'

      const baseClaims = {
        iss: server.#issuer,
        sub: member.subject,
        azp: clientId,
        sid,
        iat: nowSeconds,
        exp,
        acr: '1',
        amr: ['pwd'],
        email_verified: true,
        ...authTimeClaim,
        ...(member.organization ? {[orgMapper]: member.organization} : {}),
        ...(member.provider ? {[idpMapper]: member.provider} : {}),
      }

      adapter.authenticated = true
      adapter.sessionId = sid
      adapter.token = rawToken
      adapter.tokenParsed = {...baseClaims}
      adapter.idTokenParsed = {...baseClaims, aud: clientId}
    }

    const buildAuthUrl = options => {
      for (const forbidden of ['password', 'passcode', 'secret', 'clientSecret', 'token', 'code', 'otp', 'username']) {
        assert.equal(forbidden in options, false, `giriş seçenekleri ${forbidden} taşıyamaz`)
      }
      const url = new URL(`${server.#issuer}/protocol/openid-connect/auth`)
      url.searchParams.set('client_id', clientId)
      url.searchParams.set('redirect_uri', options.redirectUri)
      url.searchParams.set('response_type', 'code')
      url.searchParams.set('scope', options.scope ? `openid ${options.scope}` : 'openid')
      url.searchParams.set('code_challenge_method', 'S256')
      url.searchParams.set('code_challenge', `pkce-${++server.#seq}`)
      url.searchParams.set('state', `state-${server.#seq}`)
      if (options.locale) url.searchParams.set('ui_locales', options.locale)
      if (options.idpHint) url.searchParams.set('kc_idp_hint', options.idpHint)
      if (options.prompt) url.searchParams.set('prompt', options.prompt)
      if (options.maxAge !== undefined) url.searchParams.set('max_age', String(options.maxAge))
      return url
    }

    const needsInteractiveAuth = request => {
      const nowSeconds = Math.floor(server.#clock.now() / 1000)
      if (request.idpHint === 'microsoft') {
        const upstreamUrl = new URL(server.microsoftConfig.authorizationUrl)
        upstreamUrl.searchParams.set('client_id', server.microsoftConfig.clientId)
        upstreamUrl.searchParams.set('response_type', 'code')
        if (request.prompt) upstreamUrl.searchParams.set('prompt', request.prompt)
        // Keycloak forwards max_age to the corporate OIDC provider only when passMaxAge is "true".
        if (server.microsoftConfig.passMaxAge === 'true' && request.maxAge !== undefined) {
          upstreamUrl.searchParams.set('max_age', String(request.maxAge))
        }
        const upstreamMaxAge = upstreamUrl.searchParams.has('max_age')
          ? Number(upstreamUrl.searchParams.get('max_age'))
          : undefined
        server.corporateProviderRequests.push(Object.freeze({
          url: upstreamUrl.href,
          prompt: upstreamUrl.searchParams.get('prompt'),
          maxAge: upstreamMaxAge,
        }))

        if (!server.#upstreamCorporateSession || !server.#ssoSession) return true
        if (request.prompt === 'login') return true
        if (!server.#ignoreMaxAge && upstreamMaxAge !== undefined) {
          if ((nowSeconds - server.#upstreamCorporateSession.authTime) > upstreamMaxAge) return true
        }
      }

      if (!server.#ssoSession) return true
      if (request.prompt === 'login') return true
      if (!server.#ignoreMaxAge && request.maxAge !== undefined) {
        if ((nowSeconds - server.#ssoSession.authTime) > request.maxAge) return true
      }
      return false
    }

    const adapter = {
      authServerUrl: ORIGIN,
      realm: server.#realmName,
      clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        if (config.onLoad === 'check-sso' && server.#ssoSession) {
          const member = server.#usersBySubject.get(server.#ssoSession.subject)
          if (member) {
            mintTokens({
              member,
              sid: server.#ssoSession.sid,
              authTime: server.#ssoSession.authTime,
            })
          }
        }
        return adapter.authenticated
      },
      async createLoginUrl(options = {}) {
        return buildAuthUrl(options).href
      },
      async login(options = {}) {
        const url = buildAuthUrl(options)
        assert.equal(url.searchParams.get('redirect_uri'), returnTo)
        const request = Object.freeze({
          url: url.href,
          clientId,
          idpHint: url.searchParams.get('kc_idp_hint'),
          prompt: url.searchParams.get('prompt'),
          maxAge: url.searchParams.has('max_age') ? Number(url.searchParams.get('max_age')) : undefined,
          codeChallengeMethod: url.searchParams.get('code_challenge_method'),
        })
        server.keycloakRequests.push(request)

        if (!needsInteractiveAuth(request)) {
          const member = server.#usersBySubject.get(server.#ssoSession.subject)
          mintTokens({
            member,
            sid: server.#ssoSession.sid,
            authTime: server.#ssoSession.authTime,
          })
          return
        }

        server.promptsOpened++
        const gate = Promise.withResolvers()
        server.#pendingPrompt = {request, resolve: gate.resolve, reject: gate.reject}
        const outcome = await gate.promise
        mintTokens(outcome)
      },
      async updateToken(minValidity = 30) {
        const nowSeconds = Math.floor(server.#clock.now() / 1000)
        if (!adapter.authenticated || !adapterSession || !server.#ssoSession ||
            server.#ssoSession.sid !== adapterSession.sid) {
          adapter.onAuthRefreshError?.()
          throw new Error('invalid_grant')
        }
        if ((nowSeconds - server.#ssoSession.lastSeen) > realmConfig.ssoSessionIdleTimeout) {
          adapter.onAuthRefreshError?.()
          throw new Error('session_expired')
        }
        server.#ssoSession.lastSeen = nowSeconds
        if (minValidity >= 0 && (adapter.tokenParsed.exp - nowSeconds) > minValidity) {
          return false
        }
        // Token refresh renews exp while preserving the original authentication timestamp (auth_time).
        const member = server.#usersBySubject.get(adapterSession.subject)
        mintTokens({
          member,
          sid: server.#ssoSession.sid,
          authTime: server.#ssoSession.authTime,
        })
        return true
      },
      async logout() {
        server.#ssoSession = null
        server.#upstreamCorporateSession = null
        adapterSession = null
      },
      clearToken() {
        adapter.authenticated = false
        adapter.sessionId = undefined
        adapter.token = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
      },
    }
    return adapter
  }
}

// Separate, isolated trial space for "id-103" so "süreyi aşan oturum" and "taze doğrulama" share zero state.
class Id103TrialSpace {
  constructor(spaceId, {maxAge = 900, ignoreMaxAge = false, omitAuthTime = false, companyGrants} = {}) {
    this.spaceId = spaceId
    let currentMs = Date.UTC(2026, 11, 23, 12, 0, 0)
    this.clock = {
      now: () => currentMs,
      advanceSeconds(seconds) { currentMs += seconds * 1000 },
    }
    this.provider = new Id103ProviderTrial({
      clock: this.clock,
      realmName: `id-103-${spaceId}`,
      ignoreMaxAge,
      omitAuthTime,
    })
    this.tenant = this.provider.tenant
    this.policy = new OrganizationPolicy({
      [this.tenant]: {maxAge},
    })
    this.companyPolicy = new CompanyPackagePolicy({
      registrationAllowed: false,
      grants: companyGrants ?? [],
    })
  }

  openClient(clientSuffix = 'web', {useFrappe = false, sharedSession = false, policy = this.policy, organizations} = {}) {
    const clientId = `idpass-${this.spaceId}-${clientSuffix}`
    const returnTo = `https://${clientSuffix}.${this.spaceId}.id-103.example.test/`
    const adapter = this.provider.createAdapter({clientId, returnTo})
    const clientOptions = {
      returnTo,
      sharedSession,
      registration: this.companyPolicy.registrationAllowed,
      providers: ['microsoft'],
      organizations: organizations ?? {microsoft: [this.tenant]},
      organizationPolicies: policy,
      now: this.clock.now,
      tabs: false,
    }
    const auth = useFrappe
      ? fromFrappe(adapter, {lang: 'tr_TR', desk_theme: 'Dark'}, clientOptions)
      : new Idpass(adapter, clientOptions)
    return {clientId, returnTo, adapter, auth}
  }
}

const flush = () => new Promise(resolve => setImmediate(resolve))

async function captureConsole(run) {
  const lines = []
  const methods = ['log', 'info', 'warn', 'error', 'debug']
  const original = Object.fromEntries(methods.map(name => [name, console[name]]))
  for (const name of methods) {
    console[name] = (...args) => lines.push(args.map(String).join(' '))
  }
  try {
    await run(lines)
  } finally {
    for (const name of methods) console[name] = original[name]
  }
}

test('id-103.test.mjs#bir: ID-103-A süreyi aşan oturum örneğinde azami yaş sağlayıcıya iletilir ve yeniden doğrulama açılır', async () => {
  assert.equal('frappe' in globalThis, false)

  const passwordOnlyInProvider = 'Kurum-103A-Gizli-Parola!'
  const spaceA = new Id103TrialSpace('stale-a', {maxAge: 900})
  const expectedIdentity = spaceA.provider.registerMember({
    subject: 'u-103-ayse',
    email: 'ayse@kurum-a.id-103.example.test',
    password: passwordOnlyInProvider,
  })
  spaceA.companyPolicy = new CompanyPackagePolicy({
    registrationAllowed: false,
    grants: [{issuer: spaceA.provider.issuer, subject: 'u-103-ayse', packages: ['kurumsal-onay']}],
  })

  const {auth, adapter} = spaceA.openClient('web')
  const webView = auth.view(ThemeCatalog.DEFAULT.get('light'))
  const desktopView = auth.view(ThemeCatalog.DEFAULT.get('dark'))
  assert.equal(webView instanceof AuthView, true)

  // Doğrulama yaşı istemci politikasından okunur.
  assert.equal(spaceA.policy.maxAgeFor(spaceA.tenant), 900)
  assert.equal(auth.maxAge(), 900)
  assert.equal(webView.maxAge(), 900)
  assert.equal(desktopView.maxAge(), 900)

  const executedOperations = []
  const guard = new SensitiveActionGuard(auth, {
    authorize: identity => spaceA.companyPolicy.allows(identity, 'kurumsal-onay'),
  })
  const pageLoads = []
  const protectedPage = new ProtectedPage(auth, async () => {
    const label = `kurumsal-panel-${pageLoads.length + 1}`
    pageLoads.push(label)
    return label
  })

  await captureConsole(async logs => {
    // 1. İlk kurumsal girişte azami yaş sağlayıcıya iletilir ve ilk oturum açılır.
    const firstLogin = webView.loginWith('microsoft')
    await flush()
    assert.equal(spaceA.provider.promptsOpened, 1)
    assert.equal(spaceA.provider.pendingPrompt?.maxAge, 900)
    assert.equal(spaceA.provider.corporateProviderRequests.at(-1)?.maxAge, 900)
    spaceA.provider.completePrompt({
      email: 'ayse@kurum-a.id-103.example.test',
      password: passwordOnlyInProvider,
    })
    await firstLogin

    const initialAuthTime = adapter.tokenParsed.auth_time
    assert.deepEqual(auth.identity, expectedIdentity)
    assert.equal(webView.state.authenticated, true)
    assert.equal(desktopView.state.authenticated, true)
    assert.equal(await protectedPage.open(), 'kurumsal-panel-1')

    // 2. Oturum düzenli yenilemelerle açık tutulur ama doğrulama yaşı (20 dk = 1200 sn) kurumun azami yaşını (900 sn) aşar.
    for (let step = 0; step < 5; step++) {
      spaceA.clock.advanceSeconds(240)
      if (step < 3) {
        await auth.refresh()
        assert.equal(auth.state.authenticated, true)
      }
    }
    assert.equal(Math.floor(spaceA.clock.now() / 1000) - initialAuthTime, 1200)
    assert.equal(webView.isVerifiedFor(), false)
    assert.equal(desktopView.isVerifiedFor(), false)

    // 3. Süreyi aşan oturumla işlem çalıştırılınca azami yaş sağlayıcıya iletilir ve yeniden doğrulama ekranı açılır.
    const pendingOperation = guard.run(({identity}) => {
      executedOperations.push(identity.subject)
      return 'onaylandi'
    })
    await flush()

    assert.equal(spaceA.provider.promptsOpened, 2, 'süreyi aşan oturum için yeniden doğrulama ekranı açılmalı')
    assert.equal(auth.state.status, 'reauthenticate')
    assert.deepEqual(webView.actions, ['logout'])
    assert.deepEqual(desktopView.actions, ['logout'])
    assert.equal(protectedPage.content, null, 'yeniden doğrulama beklenirken korunan sayfa içeriği temizlenmeli')
    assert.deepEqual(executedOperations, [], 'yeniden doğrulama tamamlanmadan işlem çalışmamalı')

    const reauthRequest = spaceA.provider.pendingPrompt
    assert.ok(reauthRequest, 'sağlayıcıda bekleyen yeniden doğrulama isteği bulunmalı')
    assert.equal(reauthRequest.maxAge, 900)
    assert.equal(reauthRequest.idpHint, 'microsoft')
    assert.equal(reauthRequest.codeChallengeMethod, 'S256')
    assert.equal(spaceA.provider.corporateProviderRequests.at(-1)?.maxAge, 900)
    assert.match(spaceA.provider.corporateProviderRequests.at(-1)?.url ?? '', /[?&]max_age=900(?:&|$)/)

    // 4. Kullanıcı sağlayıcı ekranında yeniden doğrulamayı tamamlayınca taze auth_time ile işlem biter.
    spaceA.provider.completePrompt({
      email: 'ayse@kurum-a.id-103.example.test',
      password: passwordOnlyInProvider,
    })
    assert.equal(await pendingOperation, 'onaylandi')
    assert.deepEqual(executedOperations, ['u-103-ayse'])
    assert.ok(adapter.tokenParsed.auth_time > initialAuthTime)
    assert.equal(webView.isVerifiedFor(), true)
    assert.deepEqual(auth.identity, expectedIdentity)

    // 5. Açık olan ProtectedPage üzerinde oturum yeniden 900 saniyeyi aştığında open() da azami yaşı ileterek yeniden doğrulama açar.
    assert.equal(await protectedPage.open(), 'kurumsal-panel-2')
    for (let step = 0; step < 4; step++) {
      spaceA.clock.advanceSeconds(240)
      if (step < 3) await auth.refresh()
    }
    const reopenedFromPage = protectedPage.open()
    await flush()
    assert.equal(spaceA.provider.promptsOpened, 3, 'süreyi aşan oturumda ProtectedPage yeniden doğrulama başlatmalı')
    assert.equal(spaceA.provider.pendingPrompt?.maxAge, 900)
    assert.equal(spaceA.provider.pendingPrompt?.idpHint, 'microsoft')
    assert.equal(spaceA.provider.corporateProviderRequests.at(-1)?.maxAge, 900)
    assert.equal(protectedPage.content, null)
    spaceA.provider.completePrompt({
      email: 'ayse@kurum-a.id-103.example.test',
      password: passwordOnlyInProvider,
    })
    assert.equal(await reopenedFromPage, null)
    assert.equal(await protectedPage.open(), 'kurumsal-panel-3')

    // 6. İkinci bir istemci ortak SSO oturumu tekrar 900 saniyeyi aştıktan sonra giriş başlattığında da yeniden doğrulama açılır.
    for (let step = 0; step < 4; step++) {
      spaceA.clock.advanceSeconds(240)
      if (step < 3) await auth.refresh()
    }
    const secondClient = spaceA.openClient('portal')
    const secondPage = new ProtectedPage(secondClient.auth, async () => 'ikinci-panel')
    const secondOpen = secondClient.auth.loginWith('microsoft')
    await flush()

    assert.equal(spaceA.provider.promptsOpened, 4)
    assert.equal(spaceA.provider.pendingPrompt?.maxAge, 900)
    assert.equal(spaceA.provider.corporateProviderRequests.at(-1)?.maxAge, 900)
    spaceA.provider.completePrompt({
      email: 'ayse@kurum-a.id-103.example.test',
      password: passwordOnlyInProvider,
    })
    await secondOpen
    assert.equal(await secondPage.open(), 'ikinci-panel')

    const serialized = JSON.stringify({
      logs,
      authState: auth.state,
      webModel: webView.model,
      desktopModel: desktopView.model,
      keycloakRequests: spaceA.provider.keycloakRequests,
      corporateRequests: spaceA.provider.corporateProviderRequests,
    })
    assert.equal(serialized.includes(passwordOnlyInProvider), false)
    assert.equal(serialized.includes('kc-secret-token-'), false)
    assert.equal(serialized.includes('sso-id-103-'), false)

    secondPage.close()
    secondClient.auth.close()
  })

  protectedPage.close()
  webView.close()
  desktopView.close()
  auth.close()
})

test('id-103.test.mjs#iki: ID-103-B taze doğrulama durumunda azami yaş iletilir ve gereksiz ekran gösterilmez', async () => {
  const passwordOnlyInProvider = 'Kurum-103B-Gizli-Parola!'
  const spaceB = new Id103TrialSpace('fresh-b', {maxAge: 900})

  // ID-103-A deneme alanından tamamen yalıtılmıştır: önceki alanın hiçbir isteği veya oturumu burada yoktur.
  assert.equal(spaceB.provider.promptsOpened, 0)
  assert.equal(spaceB.provider.keycloakRequests.length, 0)

  const expectedIdentity = spaceB.provider.registerMember({
    subject: 'u-103-bora',
    email: 'bora@kurum-a.id-103.example.test',
    password: passwordOnlyInProvider,
  })
  spaceB.companyPolicy = new CompanyPackagePolicy({
    registrationAllowed: false,
    grants: [{issuer: spaceB.provider.issuer, subject: 'u-103-bora', packages: ['kurumsal-onay']}],
  })

  const primary = spaceB.openClient('web')
  const primaryView = primary.auth.view('light')
  const guard = new SensitiveActionGuard(primary.auth, {
    authorize: identity => spaceB.companyPolicy.allows(identity, 'kurumsal-onay'),
  })
  const protectedPage = new ProtectedPage(primary.auth, async () => 'taze-kurumsal-veri')

  await captureConsole(async logs => {
    // 1. İlk giriş yalnız bir kez sağlayıcı ekranında tamamlanır.
    const initialSignIn = primaryView.loginWith('microsoft')
    await flush()
    assert.equal(spaceB.provider.promptsOpened, 1)
    assert.equal(spaceB.provider.pendingPrompt?.maxAge, 900)
    spaceB.provider.completePrompt({
      email: 'bora@kurum-a.id-103.example.test',
      password: passwordOnlyInProvider,
    })
    await initialSignIn
    assert.deepEqual(primary.auth.identity, expectedIdentity)

    // 2. Yalnız 120 saniye geçer (120 sn <= 900 sn maxAge): doğrulama tazedir.
    spaceB.clock.advanceSeconds(120)
    assert.equal(primaryView.maxAge(), 900)
    assert.equal(primaryView.isVerifiedFor(), true)

    // Görsel tema geçişi oturum durumunu değiştirmez ve doğrulama ekranı açmaz.
    primaryView.setTheme('dark')
    assert.equal(primaryView.theme.mode, 'dark')
    assert.equal(primaryView.state.authenticated, true)

    // 3. Taze doğrulama ile korunan işlem, verifyIdentity ve ProtectedPage çalıştırılır: yeni yönlendirme ve ekran açılmaz.
    const requestsBefore = spaceB.provider.keycloakRequests.length
    const opResult = await guard.run(({identity}) => `islem:${identity.subject}`)
    await primaryView.verifyIdentity()
    const pageContent = await protectedPage.open()

    assert.equal(opResult, 'islem:u-103-bora')
    assert.equal(pageContent, 'taze-kurumsal-veri')
    assert.equal(spaceB.provider.keycloakRequests.length, requestsBefore, 'taze oturumda yeni yönlendirme başlatılmamalı')
    assert.equal(spaceB.provider.promptsOpened, 1, 'gereksiz yeniden doğrulama ekranı açılmamalı')
    assert.equal(spaceB.provider.pendingPrompt, null)

    // 4. Aynı kurumun ikinci istemcisi (Frappe görünüm tercihiyle ama Frappe kurulumu olmadan) giriş başlattığında
    //    azami yaş (max_age=900) prompt=login zorlaması olmadan sağlayıcıya iletilir; taze SSO oturumu ek ekran açmadan tamamlanır.
    const secondary = spaceB.openClient('masa', {useFrappe: true})
    const secondaryView = secondary.auth.view(themeFromFrappe({desk_theme: 'Dark'}))
    assert.equal(secondaryView.maxAge(), 900)

    const ssoState = await secondaryView.loginWith('microsoft')
    assert.deepEqual(ssoState, {status: 'authenticated', authenticated: true})
    assert.deepEqual(secondary.auth.identity, expectedIdentity)

    const lastKcRequest = spaceB.provider.keycloakRequests.at(-1)
    const lastCorpRequest = spaceB.provider.corporateProviderRequests.at(-1)
    assert.equal(lastKcRequest?.maxAge, 900, 'istemci politikasındaki azami yaş Keycloak isteğine iletilmeli')
    assert.equal(lastKcRequest?.prompt, null, 'taze doğrulamada gereksiz ekran açacak prompt=login zorlanmamalı')
    assert.equal(lastCorpRequest?.maxAge, 900, 'Keycloak azami yaşı kurumsal sağlayıcıya iletmeli')
    assert.equal(lastCorpRequest?.prompt, null)
    assert.equal(spaceB.provider.promptsOpened, 1, 'taze doğrulamada ikinci istemci için de gereksiz ekran gösterilmez')
    assert.equal(spaceB.provider.pendingPrompt, null)

    const serialized = JSON.stringify({
      logs,
      primaryState: primary.auth.state,
      secondaryModel: secondaryView.model,
    })
    assert.equal(serialized.includes(passwordOnlyInProvider), false)
    assert.equal(serialized.includes('kc-secret-token-'), false)

    secondaryView.close()
    secondary.auth.close()
  })

  protectedPage.close()
  primaryView.close()
  primary.auth.close()
})

test('ID-103 kurum politikası sınırlarını, sağlayıcı azami yaş ayarını ve uygulama yetki ayrımını korur', async () => {
  // 1. keycloak.json kurumsal OIDC sağlayıcısında passMaxAge, PKCE S256 ve auth_time/organization eşleyicilerini taşır.
  const msProvider = realmConfig.identityProviders.find(idp => idp.alias === 'microsoft')
  assert.equal(msProvider?.providerId, 'oidc')
  assert.equal(msProvider?.config?.passMaxAge, 'true')
  assert.equal(msProvider?.config?.pkceEnabled, 'true')
  assert.equal(msProvider?.config?.pkceMethod, 'S256')

  const localClient = realmConfig.clients.find(client => client.clientId === 'idpass-local')
  assert.equal(localClient?.directAccessGrantsEnabled, false)
  const mappers = new Map(localClient.protocolMappers.map(mapper => [mapper.name, mapper]))
  assert.equal(mappers.get('auth_time')?.config['claim.name'], 'auth_time')
  assert.equal(mappers.get('organization')?.config['claim.name'], 'idp_tenant')

  // 2. İki farklı kurum aynı uygulamayı paylaştığında zorunlu yaş yalnız politikası olan kuruma uygulanır.
  const multiPolicy = new OrganizationPolicy({
    'kurum-siki': {maxAge: 300},
    'kurum-esnek': {secondFactor: false},
  })
  assert.equal(multiPolicy.maxAgeFor('kurum-siki'), 300)
  assert.equal(multiPolicy.maxAgeFor('kurum-esnek'), undefined)

  const multiSpace = new Id103TrialSpace('multi', {maxAge: 300})
  const esnekPw = 'Esnek-Kurum-Parola-103!'
  multiSpace.provider.registerMember({
    subject: 'u-esnek-1',
    email: 'uye@kurum-esnek.example.test',
    password: esnekPw,
    organization: 'kurum-esnek',
  })
  const esnekClient = multiSpace.openClient('esnek', {
    policy: multiPolicy,
    organizations: {microsoft: ['kurum-siki', 'kurum-esnek']},
  })
  const esnekLogin = esnekClient.auth.loginWith('microsoft', {organization: 'kurum-esnek'})
  await flush()
  assert.equal(multiSpace.provider.pendingPrompt?.maxAge, undefined)
  multiSpace.provider.completePrompt({email: 'uye@kurum-esnek.example.test', password: esnekPw})
  await esnekLogin
  multiSpace.clock.advanceSeconds(240)
  await esnekClient.auth.refresh()
  multiSpace.clock.advanceSeconds(200)
  // 440 sn > 300 sn olsa bile kurum-esnek için maxAge kuralı olmadığından oturum geçerli kalır.
  assert.equal((await esnekClient.auth.authorize()).authenticated, true)
  assert.equal(esnekClient.auth.isVerifiedFor(), true)
  assert.equal(esnekClient.auth.isVerifiedFor({organization: 'kurum-esnek'}), true)
  assert.equal(esnekClient.auth.isVerifiedFor({organization: 'unknown'}), false)
  await assert.rejects(esnekClient.auth.verifyIdentity({organization: 'kurum-siki'}), {code: 'AUTH_REQUIRED'})
  esnekClient.auth.close()

  // 3. Sağlayıcı max_age parametresini yok sayıp eski auth_time döndürürse veya auth_time eksikse istemci oturumu reddeder.
  for (const [label, brokenOpts] of [
    ['eski auth_time', {ignoreMaxAge: true}],
    ['eksik auth_time', {omitAuthTime: true}],
  ]) {
    const brokenSpace = new Id103TrialSpace(`broken-${label.slice(0, 4)}`, {maxAge: 300, ...brokenOpts})
    const pw = 'Bozuk-Saglayici-Parola-103!'
    brokenSpace.provider.registerMember({
      subject: 'u-broken',
      email: 'uye@broken.example.test',
      password: pw,
    })
    const first = brokenSpace.openClient('first')
    const login1 = first.auth.loginWith('microsoft')
    await flush()
    brokenSpace.provider.completePrompt({email: 'uye@broken.example.test', password: pw})
    if (brokenOpts.omitAuthTime) {
      assert.equal((await login1).status, 'rejected', label)
      assert.equal(first.auth.identity, null, label)
      assert.equal(first.adapter.token, undefined, label)
      first.auth.close()
      continue
    }
    await login1
    brokenSpace.clock.advanceSeconds(240)
    await first.auth.refresh()
    brokenSpace.clock.advanceSeconds(120)
    first.auth.close()

    // Sağlayıcı süreyi aşan SSO oturumunu yeniden doğrulama açmadan döndürürse istemci eski belirteci reddeder.
    const second = brokenSpace.openClient('second')
    const staleReturn = await second.auth.loginWith('microsoft')
    assert.equal(staleReturn.status, 'rejected', label)
    assert.equal(second.auth.identity, null, label)
    assert.equal(second.adapter.token, undefined, label)
    second.auth.close()
  }

  // 4. Giriş doğrulaması ile uygulama yetkisi ve kayıt izni ayrıdır; arayüz parola veya tema verisiyle politika kabul etmez.
  const authzSpace = new Id103TrialSpace('authz', {maxAge: 600, companyGrants: []})
  const authzPw = 'Yetki-Ayrimi-Parola-103!'
  authzSpace.provider.registerMember({
    subject: 'u-yetkisiz',
    email: 'yetkisiz@kurum.example.test',
    password: authzPw,
  })
  const authzClient = authzSpace.openClient('app')
  await assert.rejects(authzClient.auth.register(), {message: 'Kayıt kapalı'})

  const signIn = authzClient.auth.loginWith('microsoft')
  await flush()
  authzSpace.provider.completePrompt({email: 'yetkisiz@kurum.example.test', password: authzPw})
  await signIn
  assert.equal(authzClient.auth.state.authenticated, true)

  let businessActionRan = false
  const strictGuard = new SensitiveActionGuard(authzClient.auth, {
    authorize: identity => authzSpace.companyPolicy.allows(identity, 'ust-paket'),
  })
  await assert.rejects(
    strictGuard.run(() => { businessActionRan = true }),
    {code: 'FORBIDDEN'},
  )
  assert.equal(businessActionRan, false)

  const view = authzClient.auth.view('light')
  assert.throws(() => new OrganizationPolicy({'kurum-a': {maxAge: 0}}), /Geçersiz kurum politikası/)
  assert.throws(() => new OrganizationPolicy({'kurum-a': {maxAge: -10}}), /Geçersiz kurum politikası/)
  assert.throws(() => new OrganizationPolicy({'kurum-a': {maxAge: '900'}}), /Geçersiz kurum politikası/)
  assert.throws(() => new OrganizationPolicy({'kurum-a': {maxAge: 300, password: 'gizli'}}), /Doğrudan parola girişi kapalı/)
  assert.throws(() => new OrganizationPolicy({'kurum-a': {maxAge: 300, theme: 'dark'}}), /Tema yapılandırması/)
  assert.throws(() => view.maxAge({password: 'gizli'}), TypeError)
  await assert.rejects(view.loginWith({password: 'gizli'}), TypeError)
  await assert.rejects(authzClient.auth.login({organization: authzSpace.tenant, password: 'gizli'}), /Doğrudan parola girişi kapalı/)
  await assert.rejects(authzClient.auth.loginWith('microsoft', {password: 'gizli'}), /Doğrudan parola girişi kapalı/)

  view.close()
  authzClient.auth.close()

  // 5. Doğrudan Keycloak yönlendirmesi (AuthView.login) ve tarayıcı eklentisi girişi de kurum politikasındaki max_age değerini iletir.
  const directSpace = new Id103TrialSpace('direct', {maxAge: 600})
  const directPw = 'Dogrudan-Kurum-Parola-103!'
  directSpace.provider.registerMember({
    subject: 'u-direct',
    email: 'uye@direct.example.test',
    password: directPw,
    organization: 'kurum-dogrudan',
    brokered: false,
  })
  const directPolicy = new OrganizationPolicy({'kurum-dogrudan': {maxAge: 600}})
  const directAdapter = directSpace.provider.createAdapter({
    clientId: 'idpass-direct',
    returnTo: 'https://direct.id-103.example.test/',
  })
  const directAuth = new Idpass(directAdapter, {
    returnTo: 'https://direct.id-103.example.test/',
    organization: 'kurum-dogrudan',
    organizationPolicies: directPolicy,
    now: directSpace.clock.now,
    tabs: false,
  })
  const directView = directAuth.view('dark')
  assert.equal(directView.maxAge(), 600)
  const directLogin = directView.login()
  await flush()
  assert.equal(directSpace.provider.pendingPrompt?.maxAge, 600)
  directSpace.provider.completePrompt({email: 'uye@direct.example.test', password: directPw})
  await directLogin
  assert.equal(directView.state.authenticated, true)
  directView.close()
  directAuth.close()

  const extId = 'abcdefghijklmnopabcdefghijklmnop'
  const extReturnTo = `https://${extId}.chromiumapp.org/auth/callback`
  const extUrls = []
  const extAdapter = directSpace.provider.createAdapter({
    clientId: 'idpass-ext-103',
    returnTo: extReturnTo,
  })
  const extension = new BrowserExtension({
    id: extId,
    redirects: {[extId]: extReturnTo},
    launchWebAuthFlow: async authUrl => {
      extUrls.push(authUrl)
      const parsed = new URL(authUrl)
      return `${extReturnTo}#state=${encodeURIComponent(parsed.searchParams.get('state'))}&error=access_denied`
    },
    resume: async () => {},
  })
  const extAuth = new Idpass(extAdapter, {
    extension,
    organization: 'kurum-dogrudan',
    organizationPolicies: directPolicy,
    now: directSpace.clock.now,
  })
  await extension.signIn({id: extId})
  assert.equal(extUrls.length, 1)
  assert.equal(new URL(extUrls[0]).searchParams.get('max_age'), '600')
  assert.equal(typeof DesktopLogin, 'function')
  extAuth.close()
})
