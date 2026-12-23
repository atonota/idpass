import assert from 'node:assert/strict'
import test from 'node:test'
import {AuthState, Idpass, ProtectedPage} from '@atonota/idpass'

const authServerUrl = 'http://localhost:8080'
const realmName = 'id-42'
const issuer = `${authServerUrl}/realms/${realmName}`
const returnTo = 'http://localhost:5173/'

// Screen-independent subscriber representing any UI surface (web bar, mobile sheet, CLI view).
class HeadlessScreen {
  #events = []
  #unsubscribe

  attach(source) {
    this.#unsubscribe = source.subscribe(state => {
      this.#events.push(state)
    })
    return this
  }

  detach() {
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
  }

  get events() { return [...this.#events] }
  get statuses() { return this.#events.map(state => state.status) }
  get current() { return this.#events.at(-1) }
}

// Isolated in-memory Keycloak 26 realm stand-in for the "id-42" test area.
class Id42Realm {
  #seq = 0
  redirects = []

  createAdapter({clientId = 'id-42-app', initialUser = null, loginUser = 'user-42', allowedPackages = new Set()} = {}) {
    const realm = this
    const issueClaims = subject => {
      const exp = Math.floor(Date.now() / 1000) + 300
      return {
        token: `opaque-access-${++realm.#seq}`,
        refreshToken: `opaque-refresh-${realm.#seq}`,
        tokenParsed: {iss: issuer, sub: subject, azp: clientId, exp, email_verified: true},
        idTokenParsed: {iss: issuer, sub: subject, aud: clientId, exp},
      }
    }

    const adapter = {
      authServerUrl,
      realm: realmName,
      clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, returnTo)
        if (initialUser) {
          adapter.authenticated = true
          Object.assign(adapter, issueClaims(initialUser))
          return true
        }
        adapter.authenticated = false
        return false
      },
      async login(options = {}) {
        assert.equal('password' in options, false)
        const target = new URL(`${issuer}/protocol/openid-connect/auth`)
        target.searchParams.set('client_id', clientId)
        target.searchParams.set('redirect_uri', options.redirectUri)
        target.searchParams.set('response_type', 'code')
        target.searchParams.set('code_challenge_method', 'S256')
        realm.redirects.push({action: 'login', url: target.href})
        if (loginUser) {
          adapter.authenticated = true
          Object.assign(adapter, issueClaims(loginUser))
        }
      },
      async register(options = {}) {
        assert.equal('password' in options, false)
        const target = new URL(`${issuer}/protocol/openid-connect/registrations`)
        target.searchParams.set('client_id', clientId)
        target.searchParams.set('redirect_uri', options.redirectUri)
        realm.redirects.push({action: 'register', url: target.href})
      },
      async updateToken() {
        if (!adapter.authenticated) throw new Error('session-secret-code')
        Object.assign(adapter, issueClaims(adapter.tokenParsed.sub))
        return true
      },
      async logout(options = {}) {
        realm.redirects.push({action: 'logout', redirectUri: options.redirectUri})
      },
      clearToken() {
        const hadSession = adapter.authenticated
        adapter.authenticated = false
        adapter.token = adapter.refreshToken = adapter.tokenParsed = adapter.idTokenParsed = undefined
        if (hadSession) adapter.onAuthLogout?.()
      },
      authorizePackage(identity, packageName) {
        return Boolean(identity && identity.issuer === issuer && allowedPackages.has(`${identity.subject}:${packageName}`))
      },
    }
    return adapter
  }
}

async function captureConsole(work) {
  const methods = ['log', 'info', 'warn', 'error', 'debug']
  const originals = Object.fromEntries(methods.map(name => [name, console[name]]))
  const logged = []
  for (const name of methods) {
    console[name] = (...args) => logged.push(args.map(String).join(' '))
  }
  try {
    await work(logged)
  } finally {
    for (const name of methods) console[name] = originals[name]
  }
}

test('ID-42-A oturumsuz bir istemci örneğiyle işlem çalıştırıldığında ilk durum misafir olur', async () => {
  const realm = new Id42Realm()
  const sessionlessAdapter = realm.createAdapter({clientId: 'id-42-guest', initialUser: null})
  const isolatedOtherAdapter = realm.createAdapter({clientId: 'id-42-other', initialUser: null})

  const sessionlessClient = new Idpass(sessionlessAdapter, {returnTo})
  const isolatedOtherClient = new Idpass(isolatedOtherAdapter, {returnTo})
  const observedTransitions = []
  sessionlessClient.subscribe(state => {
    if (state.status !== AuthState.IDLE.status) observedTransitions.push(state)
  })

  const initialSessionState = await sessionlessClient.start()
  const lateScreen = new HeadlessScreen().attach(sessionlessClient)

  assert.deepEqual(initialSessionState, {status: 'guest', authenticated: false})
  assert.equal(initialSessionState, AuthState.GUEST)
  assert.deepEqual(observedTransitions, [AuthState.GUEST])
  assert.equal(observedTransitions[0].status, 'guest')
  assert.deepEqual(lateScreen.events, [AuthState.GUEST])
  assert.equal(sessionlessClient.identity, null)

  // Tekrar başlatma veya aynı misafir bildirimi abonelere kopya durum göndermez.
  await sessionlessClient.start()
  sessionlessAdapter.onAuthLogout()
  assert.deepEqual(observedTransitions, [AuthState.GUEST])
  assert.deepEqual(lateScreen.events, [AuthState.GUEST])

  // Yalıtılmış diğer istemci örneği bu işlemden etkilenmez.
  assert.equal(isolatedOtherClient.state, AuthState.IDLE)

  lateScreen.detach()
  sessionlessClient.close()
  isolatedOtherClient.close()
})

test('ID-42-B abonelikten ayrılan ekran sonraki bildirimleri almaz ve aktif ekrana yalnız değişim gider', async () => {
  const realm = new Id42Realm()
  const detachedScenarioAdapter = realm.createAdapter({clientId: 'id-42-screen', initialUser: null, loginUser: 'user-42'})
  const untouchedGuestAdapter = realm.createAdapter({clientId: 'id-42-isolated-guest', initialUser: null, loginUser: null})

  const auth = new Idpass(detachedScenarioAdapter, {returnTo})
  const untouchedGuest = new Idpass(untouchedGuestAdapter, {returnTo})
  await untouchedGuest.start()

  const activeScreen = new HeadlessScreen().attach(auth)
  const detachedScreen = new HeadlessScreen().attach(auth)

  await auth.start()
  assert.deepEqual(detachedScreen.statuses, ['idle', 'guest'])

  // Ekran abonelikten ayrılır; tekrar çağrılması güvenlidir.
  detachedScreen.detach()
  detachedScreen.detach()

  await auth.login()
  // Aynı oturumda yenileme ve yetkilendirme durumu değiştirmez; aktif ekrana tekrar bildirim gitmez.
  await auth.refresh()
  await auth.authorize()

  // Aynı süresi dolmuş durumun arka arkaya tetiklenmesi yalnız tek bildirim üretir.
  detachedScenarioAdapter.onTokenExpired()
  detachedScenarioAdapter.onTokenExpired()
  detachedScenarioAdapter.onAuthRefreshError()

  await auth.logout()
  detachedScenarioAdapter.onAuthLogout()
  auth.close()
  auth.close()

  assert.deepEqual(detachedScreen.statuses, ['idle', 'guest'])
  assert.deepEqual(activeScreen.events.filter(event => event.status === 'expired').map(event => event.reason),
    ['token-expired', 'session-expired'])
  assert.deepEqual(activeScreen.statuses, [
    'idle',
    'guest',
    'login',
    'authenticated',
    'expired',
    'expired',
    'logout',
    'guest',
    'closed',
  ])
  assert.equal(untouchedGuest.state, AuthState.GUEST)
  untouchedGuest.close()
})

test('Bildirim akışı sırasında abonelikten ayrılan ekran o geçişin bildirimini de almaz', async () => {
  const realm = new Id42Realm()
  const auth = new Idpass(realm.createAdapter({clientId: 'id-42-inline'}), {returnTo})
  const secondScreenSeen = []
  let detachSecond

  auth.subscribe(state => {
    if (state.status === 'guest') detachSecond?.()
  })
  detachSecond = auth.subscribe(state => {
    secondScreenSeen.push(state.status)
  })

  await auth.start()
  assert.deepEqual(secondScreenSeen, ['idle'])
  auth.close()
})

test('Durumlar AuthState sınıfında tanımlanır ve geçersiz abone istemciyi bozmaz', () => {
  const statuses = AuthState.values().map(state => state.status)
  assert.deepEqual(statuses, [
    'idle',
    'guest',
    'login',
    'register',
    'resetPassword',
    'logout',
    'authenticated',
    'unverified',
    'rejected',
    'expired',
    'error',
    'closed',
  ])
  for (const state of AuthState.values()) {
    assert.equal(Object.isFrozen(state), true)
    assert.deepEqual(Object.keys(state), ['status', 'authenticated'])
    assert.equal(new AuthState(state.status), state)
    assert.equal(AuthState.changed(state, state), false)
  }
  assert.equal(AuthState.changed(AuthState.GUEST, AuthState.AUTHENTICATED), true)
  assert.equal(Idpass.State, AuthState)
  assert.throws(() => AuthState.of('unknown'), RangeError)

  const realm = new Id42Realm()
  const auth = new Idpass(realm.createAdapter(), {returnTo})
  assert.throws(() => auth.subscribe(null), TypeError)
  const screen = new HeadlessScreen().attach(auth)
  assert.deepEqual(screen.statuses, ['idle'])
  auth.close()
})

test('Headless UI Frappe kurulmadan farklı istemcilere parola toplamadan aynı giriş mantığını sunar', async () => {
  assert.equal('frappe' in globalThis, false)
  assert.equal('document' in globalThis, false)
  assert.equal(Idpass.prototype.login.length, 0)
  assert.equal(Idpass.prototype.register.length, 0)

  const realm = new Id42Realm()
  const adapter = realm.createAdapter({
    clientId: 'id-42-multi-surface',
    initialUser: null,
    loginUser: 'permanent-subject-42',
    allowedPackages: new Set(['permanent-subject-42:core']),
  })
  const auth = new Idpass(adapter, {returnTo})
  const webHeader = new HeadlessScreen().attach(auth)
  const mobileDrawer = new HeadlessScreen().attach(auth)
  const billingPage = new ProtectedPage(auth, async () => {
    if (!adapter.authorizePackage(auth.identity, 'enterprise-billing')) return 'paket-yetkisi-yok'
    return 'fatura-paneli'
  })

  await captureConsole(async logged => {
    await auth.register()
    await auth.login()
    const pageResult = await billingPage.open()

    assert.deepEqual(webHeader.statuses, mobileDrawer.statuses)
    assert.equal(auth.state, AuthState.AUTHENTICATED)
    assert.deepEqual(auth.identity, {issuer, subject: 'permanent-subject-42'})

    // Giriş ve uygulama/paket yetkisi ayrı denetlenir.
    assert.equal(adapter.authorizePackage(auth.identity, 'core'), true)
    assert.equal(adapter.authorizePackage(auth.identity, 'enterprise-billing'), false)
    assert.equal(pageResult, 'paket-yetkisi-yok')

    assert.equal(realm.redirects.some(entry => entry.action === 'register' && entry.url.startsWith(`${issuer}/protocol/openid-connect/registrations`)), true)
    assert.equal(realm.redirects.some(entry => entry.action === 'login' && entry.url.includes('code_challenge_method=S256')), true)

    const serializedStates = JSON.stringify(webHeader.events)
    const serializedLogs = logged.join('\n')
    for (const secret of ['opaque-access', 'opaque-refresh', 'session-secret-code', 'permanent-subject-42', 'password']) {
      assert.equal(serializedStates.includes(secret), false)
      assert.equal(serializedLogs.includes(secret), false)
    }
  })

  auth.close()
})
