import assert from 'node:assert/strict'
import test from 'node:test'
import {AuthView, Idpass, ProtectedPage, ThemeCatalog, ThemeConfig} from '@atonota/idpass'
import {fromFrappe, themeFromFrappe} from '@atonota/idpass/frappe'

const ORIGIN = 'http://localhost:8080'
const REALM_NAME = 'id-58'
const ISSUER = `${ORIGIN}/realms/${REALM_NAME}`

// Separate visual theme configuration factory; returns fresh frozen configurations per scenario.
function createThemeConfiguration({lightAccent = '#00aacc', darkAccent = '#16b1d0'} = {}) {
  return new ThemeCatalog({
    light: {
      mode: 'light',
      tokens: {
        background: '#f4f5f7',
        surface: '#ffffff',
        text: '#1b1f24',
        mutedText: '#4b5563',
        primary: lightAccent,
        border: '#cfd4dc',
        radius: 10,
      },
    },
    dark: {
      mode: 'dark',
      tokens: {
        background: '#17171a',
        surface: '#1f1f23',
        text: '#ececf0',
        mutedText: '#a8a8b3',
        primary: darkAccent,
        border: '#3a3a42',
        radius: 10,
      },
    },
  })
}

// Application-owned package & registration policy; kept independent from Keycloak authentication and UI theme.
class CompanyAccessPolicy {
  #packagesByIdentity = new Map()
  #registrationOpen

  constructor({registrationOpen = true, grants = []} = {}) {
    this.#registrationOpen = registrationOpen
    for (const {issuer, subject, packages} of grants) {
      this.#packagesByIdentity.set(`${issuer}|${subject}`, new Set(packages))
    }
  }

  get registrationOpen() {
    return this.#registrationOpen
  }

  hasPackage(identity, packageName) {
    if (!identity) return false
    return this.#packagesByIdentity.get(`${identity.issuer}|${identity.subject}`)?.has(packageName) ?? false
  }
}

// Isolated in-memory Keycloak 26 OIDC + PKCE sandbox dedicated to the "id-58" test realm.
class Id58KeycloakSandbox {
  realm = REALM_NAME
  clientId
  returnTo
  initCount = 0
  loginCount = 0
  registerCount = 0
  resetCount = 0
  refreshCount = 0
  logoutCount = 0
  clearTokenCount = 0
  redirects = []
  activeAuthRequest = null
  #subject
  #emailVerified
  #deferLogin
  #pendingGate = null
  #seq = 0

  constructor({clientId, returnTo, subject, emailVerified = true, deferLogin = false}) {
    this.clientId = clientId
    this.returnTo = returnTo
    this.#subject = subject
    this.#emailVerified = emailVerified
    this.#deferLogin = deferLogin
  }

  setEmailVerified(verified) {
    this.#emailVerified = verified
  }

  navigate = url => {
    this.redirects.push({kind: 'forgot-credentials', url})
    this.resetCount++
  }

  completePendingLogin() {
    assert.ok(this.#pendingGate, 'bekleyen giriş akışı bulunamadı')
    const gate = this.#pendingGate
    this.#pendingGate = null
    gate.resolve()
  }

  createAdapter() {
    const sandbox = this
    const issueTokens = () => {
      const exp = Math.floor(Date.now() / 1000) + 300
      adapter.authenticated = true
      adapter.token = `private-access-token-${++sandbox.#seq}`
      adapter.refreshToken = `private-refresh-token-${sandbox.#seq}`
      adapter.tokenParsed = {
        iss: ISSUER,
        sub: sandbox.#subject,
        azp: sandbox.clientId,
        exp,
        email_verified: sandbox.#emailVerified,
      }
      adapter.idTokenParsed = {
        iss: ISSUER,
        sub: sandbox.#subject,
        aud: sandbox.clientId,
        azp: sandbox.clientId,
        exp,
      }
    }

    const buildAuthUrl = (endpoint, options = {}) => {
      const url = new URL(`${ISSUER}/protocol/openid-connect/${endpoint}`)
      url.searchParams.set('client_id', sandbox.clientId)
      url.searchParams.set('redirect_uri', options.redirectUri)
      url.searchParams.set('response_type', 'code')
      url.searchParams.set('scope', 'openid')
      url.searchParams.set('code_challenge_method', 'S256')
      url.searchParams.set('code_challenge', `pkce-challenge-${++sandbox.#seq}`)
      url.searchParams.set('state', `oidc-state-${sandbox.#seq}`)
      if (options.locale) url.searchParams.set('ui_locales', options.locale)
      if (options.prompt) url.searchParams.set('prompt', options.prompt)
      return url.href
    }

    const adapter = {
      authServerUrl: ORIGIN,
      realm: REALM_NAME,
      clientId: sandbox.clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, sandbox.returnTo)
        sandbox.initCount++
        return false
      },
      async createLoginUrl(options = {}) {
        return buildAuthUrl('auth', options)
      },
      async login(options = {}) {
        assert.equal('password' in options, false)
        sandbox.loginCount++
        const url = buildAuthUrl('auth', options)
        sandbox.activeAuthRequest = Object.freeze({
          requestNumber: sandbox.loginCount,
          url,
          state: new URL(url).searchParams.get('state'),
        })
        sandbox.redirects.push({kind: 'login', url})
        if (sandbox.#deferLogin) {
          sandbox.#pendingGate = Promise.withResolvers()
          await sandbox.#pendingGate.promise
        }
        issueTokens()
        sandbox.activeAuthRequest = null
      },
      async register(options = {}) {
        assert.equal('password' in options, false)
        sandbox.registerCount++
        const url = buildAuthUrl('registrations', options)
        sandbox.redirects.push({kind: 'register', url})
      },
      async updateToken() {
        sandbox.refreshCount++
        if (!adapter.authenticated) throw new Error('private-session-closed')
        issueTokens()
        return true
      },
      async logout(options = {}) {
        sandbox.logoutCount++
        const url = new URL(`${ISSUER}/protocol/openid-connect/logout`)
        url.searchParams.set('post_logout_redirect_uri', options.redirectUri)
        sandbox.redirects.push({kind: 'logout', url: url.href})
      },
      clearToken() {
        sandbox.clearTokenCount++
        adapter.authenticated = false
        adapter.token = undefined
        adapter.refreshToken = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
      },
    }
    return adapter
  }
}

async function captureConsole(work) {
  const entries = []
  const methods = ['log', 'info', 'warn', 'error', 'debug']
  const originals = Object.fromEntries(methods.map(name => [name, console[name]]))
  for (const name of methods) {
    console[name] = (...args) => entries.push(args.map(String).join(' '))
  }
  try {
    await work(entries)
  } finally {
    for (const name of methods) console[name] = originals[name]
  }
}

test('ID-58-A açık ve koyu tema: aynı durumdaki iki görünüm ayrı görsel değerlerle aynı eylemleri sunar', async () => {
  assert.equal('frappe' in globalThis, false)

  const returnTo = 'https://app-a.id-58.example.test/'
  const sandbox = new Id58KeycloakSandbox({
    clientId: 'id-58-light-dark',
    returnTo,
    subject: 'user-id58-a',
    deferLogin: true,
  })
  const policy = new CompanyAccessPolicy({
    registrationOpen: true,
    grants: [{issuer: ISSUER, subject: 'user-id58-a', packages: ['temel-paket']}],
  })
  const themes = createThemeConfiguration({lightAccent: '#0099bb', darkAccent: '#22ccee'})
  const adapter = sandbox.createAdapter()
  const auth = new Idpass(adapter, {
    returnTo,
    registration: policy.registrationOpen,
    navigate: sandbox.navigate,
  })

  const lightView = auth.view({themes, theme: 'light'})
  const darkView = auth.view({themes, theme: 'dark'})

  const lightSnapshots = []
  const darkSnapshots = []
  lightView.subscribe(model => lightSnapshots.push(model))
  darkView.subscribe(model => darkSnapshots.push(model))

  const assertViewsAligned = expectedActions => {
    assert.equal(lightView.theme.mode, 'light')
    assert.equal(darkView.theme.mode, 'dark')
    assert.notDeepEqual(lightView.theme.tokens, darkView.theme.tokens)
    assert.deepEqual(
      Object.keys(auth.state),
      auth.state.reason ? ['status', 'authenticated', 'reason', 'relogin'] : ['status', 'authenticated'],
    )
    assert.equal(lightView.state, auth.state)
    assert.equal(darkView.state, auth.state)
    assert.deepEqual(lightView.actions, expectedActions)
    assert.deepEqual(darkView.actions, expectedActions)
    assert.deepEqual(lightView.actions, darkView.actions)
  }

  await captureConsole(async logs => {
    // 1. Başlangıç (idle) durumu
    assertViewsAligned(['start', 'login', 'register', 'resetPassword'])

    // 2. Misafir (guest) durumu
    await lightView.start()
    assert.equal(auth.state.status, 'guest')
    assertViewsAligned(['login', 'register', 'resetPassword'])

    // 3. Giriş yönlendirmesi sürerken (login) ve tamamlandığında (authenticated)
    const loginFlow = darkView.login()
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(auth.state.status, 'login')
    assertViewsAligned(['logout'])

    sandbox.completePendingLogin()
    await loginFlow
    assert.equal(auth.state.status, 'authenticated')
    assertViewsAligned(['authorize', 'refresh', 'logout'])

    // Giriş ile uygulama paket yetkisi ayrı denetlenir
    await lightView.authorize()
    assert.deepEqual(auth.identity, {issuer: ISSUER, subject: 'user-id58-a'})
    assert.equal(policy.hasPackage(auth.identity, 'temel-paket'), true)
    assert.equal(policy.hasPackage(auth.identity, 'kurumsal-ek-paket'), false)

    // 4. Süresi dolmuş belirteç (expired) durumu
    adapter.onTokenExpired()
    assert.equal(auth.state.status, 'expired')
    assertViewsAligned(['login', 'resetPassword', 'logout'])

    // 5. E-postası henüz doğrulanmamış (unverified) durum
    sandbox.setEmailVerified(false)
    const unverifiedLogin = lightView.login()
    await new Promise(resolve => setImmediate(resolve))
    sandbox.completePendingLogin()
    await unverifiedLogin
    assert.equal(auth.state.status, 'unverified')
    assertViewsAligned(['login', 'logout'])

    // 6. Kayıt, parola sıfırlama ve çıkış (guest) ile kapanış (closed) durumları
    await darkView.logout()
    assert.equal(auth.state.status, 'guest')
    assertViewsAligned(['login', 'register', 'resetPassword'])

    await lightView.register()
    assert.equal(sandbox.registerCount, 1)
    assertViewsAligned(['login', 'register', 'resetPassword'])

    await darkView.resetPassword()
    assert.equal(sandbox.resetCount, 1)
    assertViewsAligned(['login', 'register', 'resetPassword'])

    // Hata (error) ve reddedilen belirteç (rejected) durumlarında da iki görünüm aynı eylemleri sunar
    const originalLogin = adapter.login
    adapter.login = async () => { throw new Error('private-network-failure') }
    await assert.rejects(lightView.login(), {message: 'Kimlik işlemi tamamlanamadı'})
    assert.equal(auth.state.status, 'error')
    assertViewsAligned(['login', 'register', 'resetPassword'])

    adapter.login = async () => {
      adapter.authenticated = true
      adapter.tokenParsed = {
        iss: ISSUER,
        sub: 'user-id58-a',
        azp: 'baska-istemci',
        exp: Math.floor(Date.now() / 1000) + 300,
        email_verified: true,
      }
    }
    await darkView.login()
    assert.equal(auth.state.status, 'rejected')
    assertViewsAligned(['login', 'register', 'resetPassword'])
    adapter.login = originalLogin

    auth.close()
    assert.equal(auth.state.status, 'closed')
    assertViewsAligned([])

    // Kayıt ve parola sıfırlama izinleri uygulama tarafından kapatıldığında da iki görünüm aynı eylemleri sunar
    const restrictedAuth = new Idpass(sandbox.createAdapter(), {
      returnTo,
      registration: false,
      resetPassword: false,
    })
    const restrictedLight = restrictedAuth.view(themes.get('light'))
    const restrictedDark = restrictedAuth.view(themes.get('dark'))
    await restrictedLight.start()
    assert.deepEqual(restrictedLight.actions, ['login'])
    assert.deepEqual(restrictedDark.actions, ['login'])
    restrictedLight.close()
    restrictedDark.close()
    restrictedAuth.close()

    // Bütün durum geçişlerinde iki görünümün sunduğu eylem dizisi birebir aynıdır
    assert.deepEqual(
      lightSnapshots.map(item => [item.state.status, item.actions]),
      darkSnapshots.map(item => [item.state.status, item.actions]),
    )

    // Tarayıcı yalnız Keycloak OIDC PKCE akışına yönlendirilir; gizli veri görünüm veya günlüğe yazılmaz
    assert.equal(sandbox.redirects.some(r => r.kind === 'login' && r.url.includes('code_challenge_method=S256')), true)
    const dumped = JSON.stringify({lightSnapshots, darkSnapshots, logs})
    for (const secret of ['private-access-token', 'private-refresh-token', 'oidc-state-', 'user-id58-a']) {
      assert.equal(dumped.includes(secret), false)
    }
  })

  lightView.close()
  darkView.close()
})

test('ID-58-B tema değişimi: açık ve koyu tema geçişleri süren giriş sürecini ve açık oturumu sıfırlamaz', async () => {
  const returnTo = 'https://app-b.id-58.example.test/'
  const sandbox = new Id58KeycloakSandbox({
    clientId: 'id-58-theme-switch',
    returnTo,
    subject: 'user-id58-b',
    deferLogin: true,
  })
  const themes = createThemeConfiguration({lightAccent: '#007799', darkAccent: '#33ddff'})
  const adapter = sandbox.createAdapter()
  const auth = new Idpass(adapter, {returnTo, navigate: sandbox.navigate})
  const view = new AuthView(auth, {themes, theme: 'light'})

  const authStatuses = []
  const viewEvents = []
  auth.subscribe(state => authStatuses.push(state.status))
  view.subscribe(model => viewEvents.push({status: model.state.status, mode: model.theme.mode, actions: model.actions}))

  await view.start()
  assert.deepEqual(authStatuses, ['idle', 'guest'])

  // Keycloak yönlendirmesi başlatılır ve giriş süreci "login" aşamasında bekler
  const pendingSignIn = view.login()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(auth.state.status, 'login')
  assert.equal(sandbox.initCount, 1)
  assert.equal(sandbox.loginCount, 1)
  const inFlightRequest = sandbox.activeAuthRequest
  assert.ok(inFlightRequest?.state)

  // Giriş sürerken tema açık -> koyu -> açık -> koyu olarak değiştirilir
  view.setTheme('dark')
  assert.equal(view.theme.mode, 'dark')
  assert.equal(view.theme.tokens.background, '#17171a')
  assert.equal(auth.state.status, 'login')

  view.setTheme('light')
  assert.equal(view.theme.mode, 'light')
  assert.equal(view.theme.tokens.background, '#f4f5f7')
  assert.equal(auth.state.status, 'login')

  view.setTheme('dark')
  // Aynı temanın tekrar seçilmesi veya geçersiz tema isteği giriş sürecini bozmaz
  const eventCountAfterDark = viewEvents.length
  view.setTheme('dark')
  assert.throws(() => view.setTheme('bilinmeyen-tema'), RangeError)
  assert.equal(view.theme.mode, 'dark')
  assert.equal(viewEvents.length, eventCountAfterDark)

  // Görünüm bileşeni yeniden bağlansa (kapatılıp yeni temayla açılsa) bile giriş süreci kesilmez
  const transientView = auth.view(themes.get('light'))
  transientView.close()
  const replacementView = auth.view(themes.get('dark'))
  assert.equal(replacementView.state.status, 'login')
  assert.equal(replacementView.theme.mode, 'dark')

  // Giriş durumu, PKCE isteği ve Keycloak çağrı sayıları sıfırlanmamıştır
  assert.deepEqual(authStatuses, ['idle', 'guest', 'login'])
  assert.equal(sandbox.initCount, 1)
  assert.equal(sandbox.loginCount, 1)
  assert.equal(sandbox.logoutCount, 0)
  assert.equal(sandbox.clearTokenCount, 0)
  assert.equal(sandbox.activeAuthRequest, inFlightRequest)

  // Bekleyen Keycloak girişi tamamlandığında aynı akış başarıyla oturum açar
  sandbox.completePendingLogin()
  const settled = await pendingSignIn
  assert.deepEqual(settled, {status: 'authenticated', authenticated: true})
  assert.deepEqual(auth.identity, {issuer: ISSUER, subject: 'user-id58-b'})
  assert.equal(view.theme.mode, 'dark')
  assert.deepEqual(view.actions, ['authorize', 'refresh', 'logout'])

  // Oturum açıkken ve korunan sayfa yüklüyken tema değişimi oturum biletini veya içeriği sıfırlamaz
  const page = new ProtectedPage(auth, async () => 'Korumalı panel verisi')
  assert.equal(await page.open(), 'Korumalı panel verisi')
  const ticketBeforeThemeSwitch = auth.ticket()
  const statusesBeforeThemeSwitch = [...authStatuses]
  const refreshCountBeforeThemeSwitch = sandbox.refreshCount
  assert.notEqual(ticketBeforeThemeSwitch, undefined)

  view.setTheme('light')
  view.setTheme('dark')

  assert.equal(auth.isCurrent(ticketBeforeThemeSwitch), true)
  assert.equal(page.content, 'Korumalı panel verisi')
  assert.deepEqual(authStatuses, statusesBeforeThemeSwitch)
  assert.equal(sandbox.refreshCount, refreshCountBeforeThemeSwitch)
  assert.deepEqual(await view.authorize(), {status: 'authenticated', authenticated: true})

  replacementView.close()
  view.close()
  auth.close()
})

test('Tema yapılandırması durumdan ve paroladan yalıtılır; Frappe görsel tercihi duruma sızmaz', async () => {
  const returnTo = 'https://guard.id-58.example.test/'
  const sandbox = new Id58KeycloakSandbox({
    clientId: 'id-58-guards',
    returnTo,
    subject: 'user-id58-guard',
  })

  // Idpass kurucusu doğrudan tema veya görsel belirteç kabul etmez
  assert.throws(
    () => new Idpass(sandbox.createAdapter(), {returnTo, theme: 'dark'}),
    {name: 'TypeError', message: 'Tema yapılandırması durumdan ayrı verilmelidir'},
  )
  assert.throws(
    () => new Idpass(sandbox.createAdapter(), {returnTo, tokens: {background: '#000'}}),
    {name: 'TypeError', message: 'Tema yapılandırması durumdan ayrı verilmelidir'},
  )

  // Tema yapılandırması oturum durumu, kimlik veya gizli anahtar taşıyamaz
  for (const forbiddenKey of ['status', 'authenticated', 'token', 'access_token', 'password', 'clientSecret', 'subject', 'issuer', 'code']) {
    assert.throws(
      () => new ThemeConfig({mode: 'light', tokens: {[forbiddenKey]: 'deger'}}),
      {name: 'TypeError', message: 'Tema yapılandırması oturum veya gizli veri taşıyamaz'},
    )
  }
  assert.throws(() => new ThemeConfig({mode: 'neon'}), TypeError)
  assert.equal(Object.isFrozen(ThemeConfig.LIGHT), true)
  assert.equal(Object.isFrozen(ThemeConfig.LIGHT.tokens), true)

  // Arayüz parola veya kimlik verisi toplamaz
  const auth = new Idpass(sandbox.createAdapter(), {returnTo, navigate: sandbox.navigate})
  const view = auth.view('light')
  assert.equal(Idpass.prototype.login.length, 0)
  assert.equal(AuthView.prototype.login.length, 0)
  assert.equal(AuthView.prototype.register.length, 0)
  assert.equal(AuthView.prototype.resetPassword.length, 0)
  await assert.rejects(view.login({password: 'gizli'}), TypeError)
  await assert.rejects(view.register('gizli'), TypeError)
  await assert.rejects(view.resetPassword('a@example.test'), TypeError)
  await assert.rejects(view.run('login', 'gizli'), TypeError)
  view.close()
  auth.close()

  // Frappe önyükleme verisi yalnızca ayrı görsel tema ve dil tercihi olarak okunur; oturum açmaz
  const themes = createThemeConfiguration()
  const boot = {
    lang: 'en_GB',
    desk_theme: 'Dark',
    user: 'Administrator',
    authenticated: true,
    token: 'ignored-secret',
  }
  const frappeAuth = fromFrappe(sandbox.createAdapter(), boot, {returnTo})
  const frappeTheme = themeFromFrappe(boot, themes)
  const frappeView = frappeAuth.view(frappeTheme)

  assert.equal(frappeView.theme.mode, 'dark')
  assert.deepEqual(await frappeView.start(), {status: 'guest', authenticated: false})
  assert.deepEqual(Object.keys(frappeAuth.state), ['status', 'authenticated'])

  frappeView.close()
  frappeAuth.close()
})
