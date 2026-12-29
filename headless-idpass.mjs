// Idpass sign-in client: constructor and read-only views. The headless-idpass-*.mjs parts add the rest.
import {DirectoryAccounts} from './directory.mjs'
import {EnterpriseRegistry} from './enterprise.mjs'
import {GroupRoles} from './group-roles.mjs'
import {AccountSessions, KeycloakAccountGateway, KeycloakSessions, KeycloakUsers, RemoteSessions, UserProfile} from './headless-account.mjs'
import {ErrorMessages, SESSION_CODES, errorCode, registeredAddress} from './headless-errors.mjs'
import {BrowserExtension} from './headless-extension.mjs'
import {IdpassLifecycle, IdpassLifecycleSteps} from './headless-idpass-lifecycle.mjs'
import {IdpassLogin, IdpassLoginSteps} from './headless-idpass-login.mjs'
import {IdpassNavigation, IdpassNavigationSteps} from './headless-idpass-navigation.mjs'
import {IdpassSessions, IdpassSessionsSteps} from './headless-idpass-sessions.mjs'
import {IdpassSettings, IdpassSettingsSteps} from './headless-idpass-settings.mjs'
import {ATTACH, AUTHENTICATED_ACTIONS, AuthState, NO_ACTIONS, PASSKEY_ACTION, PENDING_ACTIONS, UNAVAILABLE_ACTIONS, UNVERIFIED_ACTIONS, defaultStorage, hidden, inner, owners, reconnectingClients, records, timedOutClients} from './headless-idpass-state.mjs'
import {IdpassVerification, IdpassVerificationSteps} from './headless-idpass-verification.mjs'
import {AuthView, ProfileSummary} from './headless-pages.mjs'
import {LOCALES, MessageLimit, OrganizationPolicy, RTL, RiskPolicy, VerificationPolicy, hasCredentialField, parseOrganizationKey} from './headless-policy.mjs'
import {parseProfilePermissions} from './headless-profile-rules.mjs'
import {Disclosure, isPlainObject} from './headless-theme.mjs'
import {LoginHelp} from './login-help.mjs'
import {LoginLimit} from './login-limit.mjs'
import {ProviderOutages} from './outages.mjs'
import {RefreshRate} from './refresh-rate.mjs'
import {SecondFactorPolicy} from './second-factor.mjs'
import {LoginTimings} from './timings.mjs'

// A native app signs in through the system browser and returns on its verified https app link.
// Custom schemes are rejected because any app may claim them.
export function mobileApp(app, returnTo) {
  const fail = () => { throw new TypeError('Geçersiz mobil uygulama') }
  if (!app || typeof app !== 'object' || typeof app.id !== 'string' || !app.id ||
      !app.links || typeof app.links !== 'object' ||
      typeof app.openBrowser !== 'function' || typeof app.resume !== 'function') fail()
  const links = new Map()
  for (const [id, link] of Object.entries(app.links)) {
    let url
    try { url = new URL(link) } catch { fail() }
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) fail()
    if ([...links.values()].includes(url.href)) fail()
    links.set(id, url.href)
  }
  if (links.get(app.id) !== returnTo) fail()
  return Object.freeze({id: app.id, link: returnTo, openBrowser: app.openBrowser, resume: app.resume})
}

export class Idpass {
  static get State() { return AuthState }
  constructor(client, {returnTo, emailLink = false, errorLog, sessionLog, desktop, extension, logoutReceiver, network, sessionStore, timings, refreshRate, loginTimeout, servers, screens = [], route, sharedSession = false, silentCheckUri, logoutTargets = [], registration = true, resetPassword = true, locale, navigate, document: page, tabs, fetch, storage, recoveryLimit, loginLimit, loginHelp, organization, maxAge, clock, verificationCooldown = 60, identityProviders, outages, providers = [], organizations = {}, enterprises = {}, profile, location, history, scopes, theme, tokens, app, adminRole = 'idpass-admin', organizationPolicies = {}, groupRoles, directory, verificationPolicy = VerificationPolicy.DEFAULT, riskPolicy = RiskPolicy.DEFAULT, now}) {
    records.set(this, {
      client: undefined,
      listeners: new Set(),
      state: AuthState.IDLE,
      init: undefined,
      pending: undefined,
      closed: false,
      returnTo: undefined,
      logoutTargets: undefined,
      registrationAllowed: undefined,
      registration: undefined,
      resetPassword: undefined,
      idleActions: undefined,
      guestActions: undefined,
      expiredActions: undefined,
      locale: undefined,
      navigate: undefined,
      reauth: false,
      signedOut: false,
      identity: null,
      sessionId: null,
      logoutSession: null,
      detachReceiver: undefined,
      lastIdentity: null,
      userProfile: undefined,
      profile: undefined,
      directory: undefined,
      session: 0,
      sharedSession: undefined,
      silentCheck: undefined,
      providers: undefined,
      organizations: undefined,
      enterprises: undefined,
      expectedProvider: undefined,
      messageLimit: undefined,
      actionStatus: null,
      passkey: Object.freeze({status: 'idle'}),
      users: undefined,
      tabs: undefined,
      channel: null,
      // Organization of the last verified sign-in. Tab events carry it, and only the same organization acts on them.
      eventScope: null,
      passwordChange: null,
      brokeredProvider: undefined,
      screens: undefined,
      route: undefined,
      verificationCooldown: undefined,
      verificationUntil: 0,
      account: undefined,
      remote: undefined,
      action: null,
      fetch: undefined,
      storage: undefined,
      passkeyResult: null,
      sessions: undefined,
      clock: undefined,
      waitTimer: undefined,
      // Time limit of the running sign-in. close() clears it and ends the wait.
      desktop: undefined,
      emailLink: undefined,
      loginLimit: undefined,
      callbackFailed: false,
      page: undefined,
      onVisible: undefined,
      cancelled: false,
      secondFactor: undefined,
      groupRoles: undefined,
      roles: null,
      app: undefined,
      appState: undefined,
      extension: undefined,
      disclosure: undefined,
      email: null,
      shared: null,
      location: undefined,
      history: undefined,
      verificationPolicy: undefined,
      riskPolicy: undefined,
      lastRisk: 'low',
      now: undefined,
      hooks: undefined,
      messages: undefined,
      errorCode: undefined,
      errorLog: undefined,
      sessionLog: undefined,
      loggedIn: false,
      identityProviders: undefined,
      outages: undefined,
      timings: undefined,
      refreshRate: undefined,
      loginTimeout: undefined,
      measuredLogin: undefined,
      // Per-application sign-in counter. A shared LoginLimit keeps one count for each client.
      loginQuota: undefined,
      servers: undefined,
      restoreServer: undefined,
      network: undefined,
      onNetwork: undefined,
      offline: undefined,
      reconnectTimer: undefined,
      sessionStore: undefined,
      onSessionStore: undefined,
      unknownSession: null,
      outageVersion: 0,
      refreshingDepth: 0,
      refreshHookFired: false,
      loginHelp: undefined,
      organization: undefined,
      organizationPolicy: undefined,
      expectedOrganization: undefined,
      lastOrganization: null,
      lastProvider: null,
      staleAuth: false,
    })
    if (theme !== undefined || tokens !== undefined) {
      throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
    }
    let home
    if (extension !== undefined) {
      if (!(extension instanceof BrowserExtension) || app !== undefined) {
        throw new TypeError('Geçersiz tarayıcı eklentisi')
      }
      if (returnTo !== undefined) {
        if (typeof returnTo !== 'string') throw new TypeError('Geçersiz dönüş adresi')
        let url
        try { url = new URL(returnTo) } catch { throw new TypeError('Geçersiz dönüş adresi') }
        if (url.href !== extension.returnTo) throw new TypeError('Geçersiz dönüş adresi')
      }
      home = extension.returnTo
    } else {
      home = registeredAddress(returnTo)
    }
    if (!Array.isArray(logoutTargets)) throw new TypeError('Geçersiz çıkış adresleri')
    // Every address here must also be in the Keycloak client's post.logout.redirect.uris.
    inner(this).logoutTargets = Object.freeze([home, ...logoutTargets.map(registeredAddress)])
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (desktop !== undefined && (app !== undefined || extension !== undefined || !desktop || typeof desktop.run !== 'function' || typeof desktop.cancel !== 'function')) {
      throw new TypeError('Geçersiz masaüstü girişi')
    }
    if (typeof emailLink !== 'boolean' || (emailLink && (desktop || app || extension))) {
      throw new TypeError('E-posta bağlantısı yalnız web uygulamalarında kullanılabilir')
    }
    inner(this).emailLink = emailLink
    inner(this).desktop = desktop
    if (logoutReceiver !== undefined && typeof logoutReceiver?.attach !== 'function') {
      throw new TypeError('Geçersiz çıkış alıcısı')
    }
    // Keycloak identity provider aliases this app accepts, for example ['microsoft'].
    if (!Array.isArray(providers) || providers.some(alias => typeof alias !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/i.test(alias))) {
      throw new TypeError('Geçersiz sağlayıcı')
    }
    inner(this).providers = new Set(providers)
    // Enterprise (SAML) sign-in: each organization has its own provider, for example {'kurum-a': 'kurum-a-saml'}.
    inner(this).enterprises = enterprises instanceof EnterpriseRegistry ? enterprises : new EnterpriseRegistry(enterprises)
    for (const alias of inner(this).enterprises.aliases) {
      if (Object.hasOwn(organizations ?? {}, alias)) throw new TypeError('Geçersiz kuruluş')
      inner(this).providers.add(alias)
    }
    // Allowed organizations per provider, for example {microsoft: ['<Entra tenant id>']}.
    if (!organizations || typeof organizations !== 'object' || Array.isArray(organizations) ||
        Object.entries(organizations).some(([alias, list]) => !inner(this).providers.has(alias) ||
          !Array.isArray(list) || list.length === 0 ||
          list.some(id => typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)))) {
      throw new TypeError('Geçersiz kuruluş')
    }
    inner(this).organizations = new Map(Object.entries(organizations).map(([alias, list]) => [alias, new Set(list)]))
    if (tabs !== undefined && tabs !== false && typeof tabs !== 'function') {
      throw new TypeError('Geçersiz sekme kanalı')
    }
    // Browsers share sign-out across tabs by default. Other runtimes opt in.
    inner(this).tabs = tabs ?? (typeof Window === 'function' && globalThis instanceof Window &&
      typeof globalThis.BroadcastChannel === 'function' ? name => new globalThis.BroadcastChannel(name) : false)
    // Keep equal to emailResendCooldownSeconds in keycloak.json. Keycloak enforces it on the server too.
    if (!Number.isInteger(verificationCooldown) || verificationCooldown < 1) {
      throw new TypeError('Geçersiz bekleme süresi')
    }
    inner(this).verificationCooldown = verificationCooldown
    if (typeof registration !== 'boolean') throw new TypeError('Geçersiz kayıt ayarı')
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    const resolvedNow = now ?? clock?.now ?? (() => Date.now())
    if (typeof resolvedNow !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    // Per-organization sign-in rule, for example {'<idp_tenant>': {secondFactor: true, maxAge: 900}}.
    inner(this).organizationPolicy = OrganizationPolicy.from(organizationPolicies, {maxAge})
    inner(this).secondFactor = new SecondFactorPolicy({adminRole, organizations: inner(this).organizationPolicy.toSecondFactorMap()})
    // Approved group-role pairs or live membership filter.
    if (groupRoles === undefined) {
      inner(this).groupRoles = undefined
    } else if (groupRoles instanceof GroupRoles) {
      inner(this).groupRoles = groupRoles
    } else if (isPlainObject(groupRoles) && Object.keys(groupRoles).length > 0) {
      inner(this).groupRoles = new GroupRoles(groupRoles)
    } else {
      throw new TypeError('Geçersiz grup rolü eşlemesi')
    }
    if (directory !== undefined && !(directory instanceof DirectoryAccounts)) {
      throw new TypeError('Geçersiz dizin bağlantısı')
    }
    inner(this).directory = directory ?? null
    inner(this).now = resolvedNow
    inner(this).verificationPolicy = verificationPolicy instanceof VerificationPolicy
      ? verificationPolicy
      : new VerificationPolicy(verificationPolicy)
    if (!(riskPolicy instanceof RiskPolicy)) throw new TypeError('Geçersiz risk politikası')
    inner(this).riskPolicy = riskPolicy
    parseProfilePermissions(profile)
    if (identityProviders !== undefined && typeof identityProviders !== 'function') {
      throw new TypeError('Geçersiz sağlayıcı kaynağı')
    }
    // Optional ProviderOutages. A provider that keeps failing is paused. The others stay open.
    if (outages !== undefined && !(outages instanceof ProviderOutages)) throw new TypeError('Geçersiz kesinti kaydı')
    inner(this).outages = outages
    if (timings !== undefined && !(timings instanceof LoginTimings)) throw new TypeError('Geçersiz süre kaydı')
    // Milliseconds Keycloak has to answer a sign-in. A later answer is a timeout, never a success.
    if (loginTimeout !== undefined && !(Number.isFinite(loginTimeout) && loginTimeout > 0)) {
      throw new TypeError('Geçersiz giriş süresi')
    }
    inner(this).timings = timings
    // Optional RefreshRate. Each Keycloak refresh request is counted as a success or a failure.
    if (refreshRate !== undefined && !(refreshRate instanceof RefreshRate)) throw new TypeError('Geçersiz yenileme kaydı')
    inner(this).refreshRate = refreshRate
    inner(this).loginTimeout = loginTimeout
    inner(this).loginHelp = loginHelp === undefined
      ? LoginHelp.DEFAULT
      : (loginHelp instanceof LoginHelp ? loginHelp : new LoginHelp(loginHelp))
    inner(this).organization = organization === undefined ? null : parseOrganizationKey(organization)
    inner(this).disclosure = new Disclosure(scopes)
    if (app !== undefined) inner(this).app = mobileApp(app, home)
    // A new application on the same adapter, for example after a reopen, replaces the old one.
    if (reconnectingClients.has(client)) throw new Error('Oturum denetimi sürüyor. Sayfayı yenileyin.')
    if (timedOutClients.has(client)) throw new Error('Önceki giriş henüz bitmedi')
    if (extension !== undefined) {
      extension[ATTACH](this)
      inner(this).extension = extension
    }
    owners.get(client)?.close()
    inner(this).client = client
    inner(this).identityProviders = identityProviders
    // Optional ReadyServers. Login, registration and reset then go only to a ready Keycloak node.
    if (servers !== undefined && typeof servers?.pick !== 'function') throw new TypeError('Geçersiz sunucu listesi')
    inner(this).servers = servers
    inner(this).returnTo = home
    inner(this).registrationAllowed = registration
    // Registration is offered only when the app allows it and the provider can start Keycloak's own form.
    const canRegister = inner(this).app ? typeof client?.createLoginUrl === 'function' : typeof client?.register === 'function'
    inner(this).registration = registration && canRegister
    inner(this).resetPassword = Boolean(resetPassword)
    inner(this).idleActions = Object.freeze([
      'start',
      'login',
      ...(inner(this).registration ? ['register'] : []),
      ...(inner(this).resetPassword ? ['resetPassword'] : []),
    ])
    inner(this).guestActions = Object.freeze([
      'login',
      ...(inner(this).registration ? ['register'] : []),
      ...(inner(this).resetPassword ? ['resetPassword'] : []),
    ])
    inner(this).expiredActions = Object.freeze([
      'login',
      ...(inner(this).resetPassword ? ['resetPassword'] : []),
      'logout',
    ])
    if (typeof sharedSession !== 'boolean') throw new TypeError('Geçersiz ortak oturum ayarı')
    if (silentCheckUri !== undefined) {
      const silent = new URL(silentCheckUri)
      if (!sharedSession || silent.origin !== new URL(home).origin || silent.username || silent.password || silent.hash || silent.search) {
        throw new TypeError('Geçersiz sessiz denetim adresi')
      }
      inner(this).silentCheck = silent.href
    }
    inner(this).sharedSession = sharedSession
    inner(this).navigate = navigate
    if (!Array.isArray(screens) || (route !== undefined && typeof route !== 'function')) {
      throw new TypeError('Geçersiz ekran listesi')
    }
    inner(this).screens = new Set(screens.map(screen => {
      const path = hidden.inApp.call(this, screen)
      if (path === null) throw new TypeError('Geçersiz ekran listesi')
      return path
    }))
    inner(this).route = route
    inner(this).users = new KeycloakUsers(client, fetch)
    inner(this).account = new AccountSessions(client, fetch)
    inner(this).remote = new RemoteSessions(client, fetch)
    inner(this).fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
    if (storage !== undefined && !(storage && ['getItem', 'setItem', 'removeItem'].every(key => typeof storage[key] === 'function'))) {
      throw new TypeError('Geçersiz saklama alanı')
    }
    inner(this).storage = storage ?? defaultStorage()
    inner(this).sessions = new KeycloakSessions(client, fetch)
    inner(this).clock = {
      now: clock?.now ?? (() => Date.now()),
      setTimeout: clock?.setTimeout ?? ((fn, ms) => globalThis.setTimeout(fn, ms)),
      clearTimeout: clock?.clearTimeout ?? (id => globalThis.clearTimeout(id)),
    }
    inner(this).errorLog = errorLog
    inner(this).sessionLog = sessionLog
    inner(this).location = location
    inner(this).history = history
    if (app !== undefined) inner(this).app = mobileApp(app, inner(this).returnTo)
    let store = storage
    if (store === undefined) { try { store = globalThis.localStorage } catch { store = undefined } }
    inner(this).messageLimit = new MessageLimit(recoveryLimit, {storage: store, now: clock?.now})
    if (loginLimit instanceof LoginLimit) inner(this).loginQuota = loginLimit
    else if (loginLimit !== undefined) inner(this).loginQuota = new LoginLimit(loginLimit, {storage: store, now: inner(this).clock.now})
    if (locale !== undefined) {
    const lang = typeof locale === 'string' && LOCALES.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
    inner(this).locale = lang
  }
    // keycloak-js reports the application initiated action result after the redirect back.
    inner(this).hooks = {
      // keycloak-js reports a failed return from the sign-in page here, before init rejects.
      // Examples: the form timed out, or old form data brought back a used code.
      onAuthError: reason => {
        inner(this).errorCode = errorCode(reason)
        if (reason === undefined || SESSION_CODES.includes(inner(this).errorCode) || reason?.error_description === 'authentication_expired') {
          inner(this).callbackFailed = true
        }
      },
      onAuthLogout: () => hidden.end.call(this, 'signed-out'),
      onAuthRefreshError: () => {
        if (inner(this).refreshingDepth > 0) {
          inner(this).refreshHookFired = true
          return
        }
        hidden.end.call(this, 'session-expired')
      },
      onTokenExpired: () => hidden.end.call(this, 'token-expired'),
      // keycloak-js reports the application initiated action result after the redirect back.
      onActionUpdate: (status, action) => {
        if (!inner(this).closed && (action === undefined || action === 'UPDATE_PASSWORD')) {
          inner(this).passwordChange = ['success', 'cancelled', 'error'].includes(status) ? status : 'error'
        }
        if (inner(this).closed) return
        if (typeof action !== 'string' || !['success', 'cancelled', 'error'].includes(status)) return
        if (action === PASSKEY_ACTION) inner(this).passkeyResult = inner(this).actionStatus = status
        inner(this).action = Object.freeze({action, status})
      },
    }
    Object.assign(client, inner(this).hooks)
    owners.set(client, this)
    inner(this).messages = new ErrorMessages(inner(this).locale)
    inner(this).userProfile = new UserProfile(this, new KeycloakAccountGateway(client, {fetch}), {directory: inner(this).directory})
    inner(this).profile = profile !== undefined ? new ProfileSummary(this, profile) : null
    // The user may confirm the email in another tab. Coming back only triggers a server read.
    if (typeof page?.addEventListener === 'function') {
      inner(this).page = page
      inner(this).onVisible = () => {
        if (page.visibilityState === 'visible') {
          if (inner(this).state.status === 'unverified') this.checkEmail().catch(() => {})
          else if (inner(this).state.status === 'unavailable') this.recheckSession().catch(() => {})
        }
      }
      page.addEventListener('visibilitychange', inner(this).onVisible)
    }
    // Connection loss is its own state. Browsers report it on window with 'offline' and 'online'.
    if (network !== undefined && network !== false && typeof network?.addEventListener !== 'function') {
      throw new TypeError('Geçersiz ağ kaynağı')
    }
    const source = network ?? (typeof Window === 'function' && globalThis instanceof Window ? globalThis : false)
    if (source) {
      inner(this).network = source
      inner(this).onNetwork = event => {
        if (event?.type === 'offline') hidden.disconnect.call(this)
        else if (event?.type === 'online') hidden.reconnect.call(this).catch(() => {})
      }
      source.addEventListener('offline', inner(this).onNetwork)
      source.addEventListener('online', inner(this).onNetwork)
    }
    if (sessionStore !== undefined && sessionStore !== false && typeof sessionStore?.addEventListener !== 'function') {
      throw new TypeError('Geçersiz oturum deposu kaynağı')
    }
    if (sessionStore) {
      inner(this).sessionStore = sessionStore
      inner(this).onSessionStore = event => {
        if (event?.type === 'unavailable' || event?.type === 'down') hidden.markStoreUnavailable.call(this)
        else if ((event?.type === 'ready' || event?.type === 'up') && inner(this).state.status === 'unavailable') {
          this.recheckSession().catch(() => {})
        }
      }
      for (const type of ['unavailable', 'down', 'ready', 'up']) {
        sessionStore.addEventListener(type, inner(this).onSessionStore)
      }
    }
    if (logoutReceiver !== undefined) inner(this).detachReceiver = logoutReceiver.attach(this)
  }

  // Result of the last Keycloak account action, for example {action: 'CONFIGURE_TOTP', status: 'cancelled'}.
  get lastAction() { return inner(this).action }

  get passwordChange() { return inner(this).passwordChange }

  get passkey() { return inner(this).passkey }

  get state() { return inner(this).state }

  // Result of the last passkey registration: 'success', 'cancelled', 'error' or null.
  get passkeyResult() { return inner(this).passkeyResult }
  // Text for the current failure in the user's language, or null when nothing failed.
  get notice() {
    if (inner(this).state.status === 'expired') return inner(this).messages.describe('session_expired')
    if (inner(this).state.status === 'unavailable') return inner(this).messages.describe('temporarily_unavailable')
    if (inner(this).state.status === 'offline') return inner(this).messages.describe('offline')
    if (inner(this).state.status === 'cancelled') return inner(this).messages.describe('access_denied')
    if (inner(this).state.status === 'error') return inner(this).messages.describe(inner(this).errorCode)
    return null
  }

  // Available headless actions depend strictly on authentication state and enabled capabilities, never on visual theme.
  get actions() {
    switch (inner(this).state.status) {
      case 'idle':
        return inner(this).idleActions
      case 'guest':
      case 'cancelled':
      case 'rejected':
      case 'error':
        return inner(this).guestActions
      case 'unverified':
        return UNVERIFIED_ACTIONS
      case 'expired':
        return inner(this).expiredActions
      case 'unavailable':
        return UNAVAILABLE_ACTIONS
      case 'authenticated':
        return AUTHENTICATED_ACTIONS
      case 'login':
      case 'register':
      case 'resetPassword':
      case 'offline':
      case 'reauthenticate':
        return PENDING_ACTIONS
      default:
        return NO_ACTIONS
    }
  }

  view(themeOptions) {
    return new AuthView(this, themeOptions)
  }

  // Text direction of the client's page. It follows the chosen language.
  get direction() { return RTL.has(inner(this).locale) ? 'rtl' : 'ltr' }

  // Verification codes keep their digit order in every language.
  get codeDirection() { return 'ltr' }

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return inner(this).identity }
  // Only client roles from approved pairs. Never a data permission.
  get approvedRoles() { return this.state.authenticated ? inner(this).roles : null }
  // Permitted account profile snapshot or configured display summary, kept separate from session state and tokens.
  get profile() { return inner(this).profile ? inner(this).profile.view : inner(this).userProfile.data }
  get userProfile() { return inner(this).userProfile }
  // Corporate directory whose allowed fields Keycloak imports, or null when none is configured.
  get directory() { return inner(this).directory }
  get allowedProfileFields() { return inner(this).userProfile.allowedFields }
  get editableProfileFields() { return inner(this).userProfile.editableFields }

  // What the app asks for, split into required and optional fields with their purpose.
  disclosure() { return inner(this).disclosure.describe(inner(this).locale) }

  get organizationPolicy() { return inner(this).organizationPolicy }

  // Reads the maximum authentication age (in seconds) required by the client policy for the organization.
  maxAge(organization) {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    if (arguments.length > 1 || hasCredentialField(organization)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (organization !== undefined) return inner(this).organizationPolicy.maxAgeFor(organization)
    return hidden.policyMaxAge.call(this)
  }

  // Sign-in help selected strictly from verified records, preserving general support.
  loginHelp(context) {
    if (inner(this).closed) throw new Error('İstemci kapalı')
    if (arguments.length > 1) throw new TypeError('Geçersiz yardım bağlamı')
    const verifiedOrg = inner(this).identity?.organization ?? inner(this).organization ?? undefined
    if (context === undefined) {
      return inner(this).loginHelp.resolve({organization: verifiedOrg, locale: inner(this).locale})
    }
    if (typeof context === 'string') {
      return inner(this).loginHelp.resolve({organization: context, locale: inner(this).locale})
    }
    if (!isPlainObject(context)) throw new TypeError('Geçersiz yardım bağlamı')
    const hasOrg = Object.hasOwn(context, 'organization')
    return inner(this).loginHelp.resolve({
      ...context,
      organization: hasOrg ? context.organization : verifiedOrg,
      locale: context.locale ?? inner(this).locale,
    })
  }

  // The data the app may use now. An unverified email is never included.
  sharedData() {
    return this.state.authenticated ? inner(this).shared : null
  }

  // Realm roles this sign-in forwards to the app. Group roles are checked against the membership source.
  // Returns null when nobody is signed in or the person changed while the source answered.
  async roles() {
    if (!this.state.authenticated || !inner(this).identity) return null
    const identity = inner(this).identity
    const roles = inner(this).client.tokenParsed?.realm_access?.roles
    const list = Array.isArray(roles) ? roles.filter(role => typeof role === 'string' && role !== '') : []
    if (inner(this).groupRoles && !inner(this).groupRoles.usesMembership) return this.approvedRoles
    const result = inner(this).groupRoles ? await inner(this).groupRoles.filter(identity, list) : Object.freeze([...new Set(list)])
    const now = inner(this).identity
    if (!this.state.authenticated || !now || now.issuer !== identity.issuer || now.subject !== identity.subject) return null
    return result
  }

}

// The class body is split by responsibility. Each part adds its public methods to the prototype
// and its internal steps to `hidden`.
const install = (target, part) => {
  const descriptors = Object.getOwnPropertyDescriptors(part.prototype)
  delete descriptors.constructor
  for (const key of Reflect.ownKeys(descriptors)) {
    if (Object.hasOwn(target, key)) throw new Error('Idpass part repeats ' + String(key))
  }
  Object.defineProperties(target, descriptors)
}
install(Idpass.prototype, IdpassNavigation)
install(hidden, IdpassNavigationSteps)
install(Idpass.prototype, IdpassVerification)
install(hidden, IdpassVerificationSteps)
install(Idpass.prototype, IdpassLifecycle)
install(hidden, IdpassLifecycleSteps)
install(Idpass.prototype, IdpassLogin)
install(hidden, IdpassLoginSteps)
install(Idpass.prototype, IdpassSettings)
install(hidden, IdpassSettingsSteps)
install(Idpass.prototype, IdpassSessions)
install(hidden, IdpassSessionsSteps)
