// The host gave no way to send the browser to Keycloak.
export class RedirectUnavailable extends Error {
  constructor() {
    super('Yönlendirme desteği yok. Keycloak sayfasına gitmek için navigate seçeneğini verin.')
    this.name = 'RedirectUnavailable'
    this.code = 'IDPASS_NO_REDIRECT'
  }
}

// Known Keycloak error codes map to plain texts. Provider details never reach the screen.
const SESSION_CODES = ['session_expired', 'invalid_grant', 'expired_code', 'token_expired', 'login_required']
const TEXTS = Object.freeze({
  tr: Object.freeze({
    session_expired: 'Oturumunuzun süresi doldu. Devam etmek için yeniden giriş yapın.',
    access_denied: 'Giriş tamamlanmadı. İsterseniz yeniden deneyin.',
    temporarily_unavailable: 'Giriş hizmeti şu anda yanıt vermiyor. Biraz sonra yeniden deneyin.',
    unknown: 'Bir sorun oluştu. Lütfen yeniden deneyin.',
  }),
  en: Object.freeze({
    session_expired: 'Your session has expired. Sign in again to continue.',
    access_denied: 'Sign-in was not completed. You can try again.',
    temporarily_unavailable: 'The sign-in service is not responding. Try again shortly.',
    unknown: 'Something went wrong. Please try again.',
  }),
})

export class ErrorMessages {
  #texts

  constructor(locale = 'tr') {
    this.#texts = TEXTS[locale] ?? TEXTS.tr
  }

  // Unknown or malformed codes get the generic text, never the code itself.
  describe(code) {
    const key = SESSION_CODES.includes(code) ? 'session_expired' : code
    return typeof key === 'string' && key !== 'unknown' && Object.hasOwn(this.#texts, key)
      ? this.#texts[key]
      : this.#texts.unknown
  }
}

// keycloak-js reports errors as {error, error_description}. Only the code is kept.
function errorCode(reason) {
  const code = typeof reason === 'string' ? reason : reason?.error
  return typeof code === 'string' && /^[a-z_]{1,64}$/.test(code) ? code : undefined
}

// Only plain https addresses (or http on localhost) without query, fragment or credentials.
function registeredAddress(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz dönüş adresi')
  const url = new URL(value)
  if (url.username || url.password || url.hash || url.search ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz dönüş adresi')
  }
  return url.href
}
// One-time values that Keycloak adds to the return address.
const CALLBACK_PARAMS = ['code', 'state', 'session_state', 'iss', 'error', 'error_description', 'error_uri', 'kc_action_status', 'kc_action']


// Readable labels for the data an app asks Keycloak for. Only these scopes can be explained.
const SCOPE_TEXT = Object.freeze({
  profile: {
    tr: {label: 'Adınız ve soyadınız', purpose: 'Uygulama sizi adınızla gösterir.'},
    en: {label: 'Your full name', purpose: 'The app shows you by your name.'},
  },
  email: {
    tr: {label: 'E-posta adresiniz', purpose: 'Uygulama size e-posta ile ulaşır.'},
    en: {label: 'Your email address', purpose: 'The app contacts you by email.'},
  },
})
const REQUIREMENT_TEXT = Object.freeze({
  tr: {true: 'Zorunlu', false: 'İsteğe bağlı'},
  en: {true: 'Required', false: 'Optional'},
})

// Explains which data the app receives and hands over only what the user may share.
export class Disclosure {
  #scopes

  constructor(scopes = {}) {
    if (!scopes || typeof scopes !== 'object' || Array.isArray(scopes)) throw new TypeError('Geçersiz kapsam listesi')
    const list = []
    for (const [scope, rule] of Object.entries(scopes)) {
      if (!Object.hasOwn(SCOPE_TEXT, scope)) throw new TypeError('Bilinmeyen kapsam')
      if (!rule || typeof rule !== 'object' || typeof rule.required !== 'boolean') throw new TypeError('Geçersiz kapsam kuralı')
      if (rule.purpose !== undefined && (typeof rule.purpose !== 'string' || !rule.purpose.trim())) {
        throw new TypeError('Geçersiz kapsam amacı')
      }
      list.push(Object.freeze({scope, required: rule.required, purpose: rule.purpose?.trim()}))
    }
    this.#scopes = Object.freeze(list)
  }

  get empty() { return this.#scopes.length === 0 }

  // Keycloak scope parameter. keycloak-js adds openid itself.
  get scope() { return this.#scopes.map(item => item.scope).join(' ') }

  // An optional email must not block sign-in. It is simply not shared until Keycloak verifies it.
  get emailOptional() { return this.#scopes.some(item => item.scope === 'email' && !item.required) }

  describe(locale = 'tr') {
    const lang = Object.hasOwn(REQUIREMENT_TEXT, locale) ? locale : 'tr'
    const view = {required: [], optional: []}
    for (const {scope, required, purpose} of this.#scopes) {
      const text = SCOPE_TEXT[scope][lang]
      view[required ? 'required' : 'optional'].push(Object.freeze({
        scope, label: text.label, requirement: REQUIREMENT_TEXT[lang][required], purpose: purpose ?? text.purpose,
      }))
    }
    return Object.freeze({required: Object.freeze(view.required), optional: Object.freeze(view.optional)})
  }

  // Copies only requested, verified fields out of the parsed token. Tokens themselves stay inside.
  share(token) {
    if (!token || typeof token !== 'object') return Object.freeze({})
    const data = {}
    for (const {scope} of this.#scopes) {
      if (scope === 'profile') {
        const name = typeof token.name === 'string' && token.name.trim()
          ? token.name.trim()
          : [token.given_name, token.family_name].filter(part => typeof part === 'string' && part.trim()).join(' ')
        if (name) data.name = name
      }
      if (scope === 'email' && token.email_verified === true && typeof token.email === 'string' && token.email) {
        data.email = token.email
      }
    }
    return Object.freeze(data)
  }
}

const LIGHT_TOKENS = Object.freeze({
  background: '#f4f5f7',
  surface: '#ffffff',
  text: '#1b1f24',
  mutedText: '#4b5563',
  primary: '#00aacc',
  border: '#cfd4dc',
  radius: '10px',
})

const DARK_TOKENS = Object.freeze({
  background: '#17171a',
  surface: '#1f1f23',
  text: '#ececf0',
  mutedText: '#a8a8b3',
  primary: '#16b1d0',
  border: '#3a3a42',
  radius: '10px',
})

const FORBIDDEN_THEME_KEYS = new Set([
  'status', 'authenticated', 'identity', 'issuer', 'iss', 'subject', 'sub',
  'token', 'accesstoken', 'idtoken', 'refreshtoken', 'actiontoken', 'sessiontoken', 'csrftoken',
  'password', 'passcode', 'secret', 'clientsecret', 'code', 'codeverifier', 'authorizationcode',
  'session', 'sessionstate', 'ticket', 'returnto', 'redirecturi', 'username', 'email',
])

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(value).length === 0
}

// Immutable visual configuration kept strictly outside authentication state.
export class ThemeConfig {
  constructor(config) {
    const raw = typeof config === 'string' ? {mode: config} : config
    if (!isPlainObject(raw)) throw new TypeError('Geçersiz tema yapılandırması')
    const {mode, name, tokens} = raw
    if (typeof mode !== 'string' || !/^(light|dark)$/i.test(mode.trim())) {
      throw new TypeError('Geçersiz tema kipi')
    }
    const normalizedMode = mode.trim().toLowerCase()
    const normalizedName = name === undefined ? normalizedMode : (typeof name === 'string' ? name.trim() : '')
    if (!normalizedName) throw new TypeError('Geçersiz tema adı')

    let resolvedTokens
    if (tokens === undefined) {
      resolvedTokens = normalizedMode === 'dark' ? DARK_TOKENS : LIGHT_TOKENS
    } else {
      if (!isPlainObject(tokens)) throw new TypeError('Geçersiz görsel yapılandırma')
      const clean = {}
      for (const [key, value] of Object.entries(tokens)) {
        const trimmedKey = key.trim()
        if (!trimmedKey) throw new TypeError('Geçersiz görsel anahtar')
        const normalizedKey = trimmedKey.replace(/[_-\s]/g, '').toLowerCase()
        if (FORBIDDEN_THEME_KEYS.has(normalizedKey) || /password|secret|passcode/i.test(trimmedKey)) {
          throw new TypeError('Tema yapılandırması oturum veya gizli veri taşıyamaz')
        }
        if (!(typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value)))) {
          throw new TypeError('Geçersiz görsel değer')
        }
        clean[trimmedKey] = value
      }
      resolvedTokens = Object.freeze(clean)
    }

    this.mode = normalizedMode
    this.name = normalizedName
    this.tokens = resolvedTokens
    Object.freeze(this)
  }

  static LIGHT = new ThemeConfig({mode: 'light', name: 'light', tokens: LIGHT_TOKENS})
  static DARK = new ThemeConfig({mode: 'dark', name: 'dark', tokens: DARK_TOKENS})

  static from(input) {
    if (input instanceof ThemeConfig) return input
    if (input === 'light') return ThemeConfig.LIGHT
    if (input === 'dark') return ThemeConfig.DARK
    if (typeof input === 'string') return new ThemeConfig(input)
    if (isPlainObject(input)) return new ThemeConfig(input)
    throw new TypeError('Geçersiz tema yapılandırması')
  }

  static equals(left, right) {
    if (left === right) return true
    if (!(left instanceof ThemeConfig) || !(right instanceof ThemeConfig)) return false
    if (left.mode !== right.mode || left.name !== right.name) return false
    const leftKeys = Object.keys(left.tokens), rightKeys = Object.keys(right.tokens)
    if (leftKeys.length !== rightKeys.length) return false
    return leftKeys.every(key => Object.hasOwn(right.tokens, key) && Object.is(left.tokens[key], right.tokens[key]))
  }
}

// Separate named visual theme catalog (e.g. light and dark palettes).
export class ThemeCatalog {
  #themes = new Map()
  #names

  constructor(themes) {
    if (!isPlainObject(themes)) throw new TypeError('Geçersiz tema kataloğu')
    const entries = Object.entries(themes)
    if (entries.length === 0) throw new TypeError('Tema kataloğu boş olamaz')
    for (const [rawKey, definition] of entries) {
      const key = rawKey.trim()
      if (!key) throw new TypeError('Geçersiz tema adı')
      if (definition instanceof ThemeConfig) {
        this.#themes.set(key, definition)
      } else if (isPlainObject(definition)) {
        const inferredMode = definition.mode ?? (/^(light|dark)$/i.test(key) ? key : undefined)
        const resolvedName = definition.name ?? key
        this.#themes.set(key, new ThemeConfig({...definition, mode: inferredMode, name: resolvedName}))
      } else {
        throw new TypeError('Geçersiz tema yapılandırması')
      }
    }
    this.#names = Object.freeze([...this.#themes.keys()])
    Object.freeze(this)
  }

  static DEFAULT = new ThemeCatalog({light: ThemeConfig.LIGHT, dark: ThemeConfig.DARK})

  has(name) {
    return typeof name === 'string' && this.#themes.has(name.trim())
  }

  get(name) {
    if (typeof name !== 'string') throw new RangeError('Tema bulunamadı')
    const theme = this.#themes.get(name.trim())
    if (!theme) throw new RangeError('Tema bulunamadı')
    return theme
  }

  names() {
    return this.#names
  }
}

// Session event versions this client understands. Version 1 comes from older clients.
//   v1: {version: 1, type: 'logout' | 'expired'}
//   v2: {version: 2, type: 'session', state: 'ended' | 'expired'}
export const SESSION_EVENT_VERSIONS = Object.freeze([1, 2])

const SESSION_EVENT_DECODERS = Object.freeze({
  1: event => ({logout: 'ended', expired: 'expired'})[event.type],
  2: event => event.type === 'session' ? ({ended: 'ended', expired: 'expired'})[event.state] : undefined,
})

// Decodes an incoming session event by its version. Unknown versions or shapes return null.
// Only the version and kind are kept; other fields are never read or stored.
export function decodeSessionEvent(event) {
  if (!event || typeof event !== 'object') return null
  const {version} = event
  if (!Number.isInteger(version) || !SESSION_EVENT_VERSIONS.includes(version)) return null
  const kind = SESSION_EVENT_DECODERS[version](event)
  return typeof kind === 'string' && Object.hasOwn({ended: 1, expired: 1}, kind) ? Object.freeze({version, kind}) : null
}

// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.

// Live owner of each adapter. Two live applications must never share one adapter's session.
const owners = new WeakMap()
const HOOKS = ['onAuthError', 'onAuthLogout', 'onAuthRefreshError', 'onTokenExpired']
const ATTACH = Symbol('idpass.extension.attach')
const CLEAR = Symbol('idpass.extension.clear')
const RUN_FLOW = Symbol('idpass.extension.flow')
const START_EXT = Symbol('idpass.extension.start')
// keycloak-js exchanges the return code in init and allows init only once per adapter.
// Every application on the same adapter shares that one result, so a processed return is never reopened.
const inits = new WeakMap()

function initOnce(client, options) {
  let init = inits.get(client)
  if (!init) {
    init = Promise.resolve().then(() => client.init(options))
    inits.set(client, init)
  }
  return init
}

// This module never reads browser globals. Redirects come from the adapter or `navigate`.
const verifiedProfiles = new WeakMap()

function parseProfilePermissions(permissions) {
  if (permissions === undefined) return Object.freeze({name: false, picture: false})
  if (permissions === null || typeof permissions !== 'object') {
    throw new TypeError('Geçersiz profil izni')
  }
  if (Array.isArray(permissions)) {
    return Object.freeze({
      name: permissions.includes('name'),
      picture: permissions.includes('picture'),
    })
  }
  const proto = Object.getPrototypeOf(permissions)
  if (proto !== Object.prototype && proto !== null) {
    throw new TypeError('Geçersiz profil izni')
  }
  return Object.freeze({
    name: permissions.name === true,
    picture: permissions.picture === true,
  })
}

function sanitizeName(value) {
  if (typeof value !== 'string' || /[\u0000-\u001f\u007f]/.test(value)) return undefined
  const trimmed = value.trim().replace(/\s+/g, ' ')
  if (!trimmed || trimmed.length > 512) return undefined
  if (/^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/.test(trimmed)) return undefined
  return trimmed
}

function sanitizePicture(value) {
  if (typeof value !== 'string' || /[\u0000-\u001f\u007f]/.test(value)) return undefined
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 2048) return undefined
  let url
  try { url = new URL(trimmed) } catch { return undefined }
  const allowedProtocol = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
  if (!allowedProtocol || url.username || url.password || url.hash) return undefined
  for (const [key, paramValue] of url.searchParams.entries()) {
    if (/(?:token|secret|key|pass|pwd|code|session|sid|auth|credential|gizli)/i.test(key)) return undefined
    if (/^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/.test(paramValue)) return undefined
  }
  return url.href
}

function projectProfile(claims, allow) {
  if (!claims) return null
  const view = {}
  if (allow.name && claims.name !== undefined) view.name = claims.name
  if (allow.picture && claims.picture !== undefined) view.picture = claims.picture
  return Object.freeze(view)
}

function sameProfileView(a, b) {
  if (a === b) return true
  if (a === null || b === null) return false
  return a.name === b.name && a.picture === b.picture &&
    ('name' in a) === ('name' in b) && ('picture' in a) === ('picture' in b)
}

export class Idpass {
  static #AUTHENTICATED_ACTIONS = Object.freeze(['authorize', 'refresh', 'logout'])
  static #UNVERIFIED_ACTIONS = Object.freeze(['login', 'logout'])
  static #PENDING_ACTIONS = Object.freeze(['logout'])
  static #NO_ACTIONS = Object.freeze([])

  #client
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', authenticated: false})
  #init
  #pending
  #closed = false
  #returnTo
  #logoutTargets
  #registration
  #resetPassword
  #idleActions
  #guestActions
  #expiredActions
  #locale
  #navigate
  #reauth = false
  #signedOut = false
  #identity = null
  #profile
  #session = 0
  #adminRole
  #app
  #appState
  #extension
  #disclosure
  #shared = null
  #location
  #history

  #hooks
  #messages
  #errorCode
  #identityProviders

  constructor(client, {returnTo, logoutTargets = [], registration = true, resetPassword = true, locale, navigate, identityProviders, profile, location, history, scopes, theme, tokens, app, extension, adminRole = 'idpass-admin'}) {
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
    this.#logoutTargets = Object.freeze([home, ...logoutTargets.map(registeredAddress)])
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    this.#adminRole = adminRole
    parseProfilePermissions(profile)
    if (identityProviders !== undefined && typeof identityProviders !== 'function') {
      throw new TypeError('Geçersiz sağlayıcı kaynağı')
    }
    // A new application on the same adapter, for example after a reopen, replaces the old one.
    this.#disclosure = new Disclosure(scopes)
    if (extension !== undefined) {
      extension[ATTACH](this)
      this.#extension = extension
    }
    owners.get(client)?.close()
    this.#client = client
    this.#identityProviders = identityProviders
    this.#returnTo = home
    this.#registration = Boolean(registration)
    this.#resetPassword = Boolean(resetPassword)
    this.#idleActions = Object.freeze([
      'start',
      'login',
      ...(this.#registration ? ['register'] : []),
      ...(this.#resetPassword ? ['resetPassword'] : []),
    ])
    this.#guestActions = Object.freeze([
      'login',
      ...(this.#registration ? ['register'] : []),
      ...(this.#resetPassword ? ['resetPassword'] : []),
    ])
    this.#expiredActions = Object.freeze([
      'login',
      ...(this.#resetPassword ? ['resetPassword'] : []),
      'logout',
    ])
    this.#navigate = navigate
    this.#location = location
    this.#history = history
    if (app !== undefined) this.#app = Idpass.#mobileApp(app, this.#returnTo)
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    this.#hooks = {
      onAuthError: reason => { this.#errorCode = errorCode(reason) },
      onAuthLogout: () => this.#publish('guest'),
      onAuthRefreshError: () => this.#expire(),
      onTokenExpired: () => this.#publish('expired'),
    }
    Object.assign(client, this.#hooks)
    owners.set(client, this)
    this.#messages = new ErrorMessages(this.#locale)
    this.#profile = new ProfileSummary(this, profile)
  }

  get state() { return this.#state }

  // Text for the current failure in the user's language, or null when nothing failed.
  get notice() {
    if (this.#state.status === 'expired') return this.#messages.describe('session_expired')
    if (this.#state.status === 'error') return this.#messages.describe(this.#errorCode)
    return null
  }

  // Available headless actions depend strictly on authentication state and enabled capabilities, never on visual theme.
  get actions() {
    switch (this.#state.status) {
      case 'idle':
        return this.#idleActions
      case 'guest':
      case 'rejected':
      case 'error':
        return this.#guestActions
      case 'unverified':
        return Idpass.#UNVERIFIED_ACTIONS
      case 'expired':
        return this.#expiredActions
      case 'authenticated':
        return Idpass.#AUTHENTICATED_ACTIONS
      case 'login':
      case 'register':
      case 'resetPassword':
        return Idpass.#PENDING_ACTIONS
      default:
        return Idpass.#NO_ACTIONS
    }
  }

  view(themeOptions) {
    return new AuthView(this, themeOptions)
  }

  // A native app signs in through the system browser and returns on its verified https app link.
  // Custom schemes are rejected because any app may claim them.
  static #mobileApp(app, returnTo) {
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

  #mobileLoginUrl(loginUrl) {
    const fail = () => { throw new Error('Geçersiz giriş adresi') }
    if (typeof loginUrl !== 'string') fail()
    const url = new URL(loginUrl)
    const params = url.searchParams
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/(auth|registrations)\/?$/.test(url.pathname) ||
        params.get('redirect_uri') !== this.#app.link || params.get('response_type') !== 'code' ||
        params.get('code_challenge_method') !== 'S256' || !params.get('code_challenge') || !params.get('state')) fail()
    return url
  }

  // Opens Keycloak in the system browser, never in an embedded view that could read the password.
  async #openMobile(kind) {
    if (typeof this.#client.createLoginUrl !== 'function') throw new Error('Mobil giriş desteklenmiyor')
    const options = this.#entryOptions()
    const url = this.#mobileLoginUrl(await (kind === 'register' && typeof this.#client.createRegisterUrl === 'function'
      ? this.#client.createRegisterUrl(options)
      : this.#client.createLoginUrl(kind === 'register' ? {...options, action: 'register'} : options)))
    if (this.#closed) return
    this.#appState = url.searchParams.get('state')
    try {
      await this.#app.openBrowser(url.href)
    } catch (error) {
      this.#appState = undefined
      throw error
    }
  }

  // The OS delivered a link to this app. Accept it only on this app's own link and for the pending sign-in.
  async acceptReturn(link) {
    if (this.#closed) throw new Error('İstemci kapalı')
    const wrong = () => { throw new Error('Yanlış uygulama dönüşü') }
    if (!this.#app || !this.#appState || typeof link !== 'string') wrong()
    let url
    try { url = new URL(link) } catch { wrong() }
    if (url.username || url.password || url.origin + url.pathname !== this.#app.link) wrong()
    const params = new URLSearchParams(url.hash ? url.hash.slice(1) : url.search.slice(1))
    if (params.get('state') !== this.#appState || params.has('code') === params.has('error')) wrong()
    this.#appState = undefined
    await this.#app.resume(url.href)
  }

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return this.#identity }

  // Permitted display summary for the screen, kept separate from session state and tokens.
  get profile() { return this.#profile.view }

  // What the app asks for, split into required and optional fields with their purpose.
  disclosure() { return this.#disclosure.describe(this.#locale) }

  // The data the app may use now. An unverified email is never included.
  sharedData() {
    return this.state.authenticated ? this.#shared : null
  }

  #captureDisclosure() {
    const {tokenParsed: access, idTokenParsed: id} = this.#client
    const data = {...access, ...id}
    const source = id?.email !== undefined ? id : access
    const mismatch = id?.email !== undefined && access.email !== undefined && id.email !== access.email
    data.email_verified = !mismatch && source.email_verified === true && access.email_verified !== false
    return this.#disclosure.share(data)
  }

  // keycloak-js parses the tokens. Accept them only for this realm and this client.
  #verified() {
    const client = this.#client
    if (!client.authenticated) return null
    const access = client.tokenParsed, id = client.idTokenParsed
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.clientId !== 'string' || !client.clientId) return null
    const issuer = base + '/realms/' + encodeURIComponent(client.realm)
    const now = Date.now() / 1000
    const fresh = token => token && typeof token === 'object' && token.iss === issuer &&
      typeof token.sub === 'string' && token.sub !== '' && Number.isFinite(token.exp) && token.exp > now
    if (!fresh(access) || access.azp !== client.clientId) return null
    if (id !== undefined) {
      if (!fresh(id)) return null
      const audience = Array.isArray(id.aud) ? id.aud : [id.aud]
      if (id.sub !== access.sub || !audience.includes(client.clientId) ||
          ((audience.length > 1 || id.azp !== undefined) && id.azp !== client.clientId)) return null
    }
    return Object.freeze({issuer, subject: access.sub})
  }

  #extractProfileClaims() {
    const id = this.#client.idTokenParsed
    const access = this.#client.tokenParsed
    const own = (source, key) => (source && typeof source === 'object' && Object.hasOwn(source, key) ? source[key] : undefined)
    const clean = (key, sanitize) => sanitize(own(id, key)) ?? sanitize(own(access, key))
    const first = clean('given_name', sanitizeName)
    const last = clean('family_name', sanitizeName)
    const joined = first && last ? `${first} ${last}` : (first ?? last)
    const name = clean('name', sanitizeName) ?? joined
    const picture = clean('picture', sanitizePicture)
    const claims = {}
    if (name !== undefined) claims.name = name
    if (picture !== undefined) claims.picture = picture
    return Object.freeze(claims)
  }

  // Login and app permission are separate checks. An admin token counts only after
  // Keycloak reports both the password and the authenticator app code (RFC 8176 amr).
  // Linking the app runs as a required action and does not add "otp", so that sign-in
  // is refused and the next one must enter the password and a fresh code.
  #secondFactorMet(access) {
    const roles = access.realm_access?.roles
    if (!Array.isArray(roles) || !roles.includes(this.#adminRole)) return true
    const amr = Array.isArray(access.amr) ? access.amr : []
    return amr.includes('pwd') && amr.includes('otp')
  }

  #settle(fallback) {
    if (this.#closed) return
    const identity = this.#verified()
    if (identity && !this.#secondFactorMet(this.#client.tokenParsed)) {
      this.#reauth = true
      this.#identity = null
      try { this.#client.clearToken?.() } catch {}
      this.#publish('rejected')
      return
    }
    if (identity && this.#client.tokenParsed.email_verified !== true && !this.#disclosure.emailOptional) {
      this.#publish('unverified')
      return
    }
    if (identity) {
      if (this.#identity && (this.#identity.issuer !== identity.issuer || this.#identity.subject !== identity.subject)) {
        this.#publish('guest')
      }
      this.#identity = identity
      this.#shared = this.#captureDisclosure()
      verifiedProfiles.set(this, this.#extractProfileClaims())
      this.#publish('authenticated')
      return
    }
    const claimed = this.#client.authenticated
    this.#identity = null
    this.#shared = null
    verifiedProfiles.delete(this)
    if (claimed) {
      try { this.#client.clearToken?.() } catch {}
    }
    this.#publish(claimed ? 'rejected' : fallback)
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('İstemci kapalı')
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status) {
    if (this.#closed) return
    if (status !== 'error') this.#errorCode = undefined
    if (status !== 'authenticated') {
      this.#identity = null
      this.#shared = null
      verifiedProfiles.delete(this)
      this.#session++
      if (status !== 'login' && status !== 'register') {
        this.#extension?.[CLEAR]({closed: false, abortActive: status === 'logout'})
      }
    }
    this.#state = Object.freeze({status, authenticated: status === 'authenticated'})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  start() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    this.#init ??= Promise.resolve().then(() => {
      if (this.#closed) return false
      return initOnce(this.#client, {flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo})
    }).then(() => {
      this.#scrubAddress()
      this.#settle('guest')
      return this.state
    }).catch(reason => {
      this.#scrubAddress()
      this.#fail(reason)
      throw new Error('Kimlik hizmeti başlatılamadı')
    })
    return this.#init.then(() => this.state)
  }

  #fail(reason) {
    this.#errorCode = errorCode(reason) ?? this.#errorCode
    this.#publish('error')
  }

  // The login callback leaves one-time values in the address. Remove them from history,
  // but keep the application's own parameters. Only the registered return path is touched.
  #scrubAddress() {
    try {
      const history = this.#history, href = this.#location?.href
      if (typeof history?.replaceState !== 'function' || typeof href !== 'string') return
      const url = new URL(href), target = new URL(this.#returnTo)
      if (url.origin !== target.origin || url.pathname !== target.pathname) return
      const strip = params => {
        let changed = false
        for (const key of CALLBACK_PARAMS) {
          if (params.has(key)) { params.delete(key); changed = true }
        }
        return changed
      }
      const query = strip(url.searchParams)
      const fragment = new URLSearchParams(url.hash.slice(1))
      const hash = strip(fragment)
      if (!query && !hash) return
      if (hash) url.hash = fragment.toString()
      history.replaceState(history.state, '', url.href.replace(/[?#]$/, '').replace('?#', '#'))
    } catch {}
  }

  // Keycloak ended the session, for example after the idle limit. Only a new login may continue.
  #expire() {
    this.#reauth = true
    this.#publish('expired')
  }

  #run(action, call, initiator) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending) {
      if (this.#pending.action === action && this.#pending.initiator === initiator) return this.#pending.promise
      if (action !== 'logout') return Promise.reject(new Error('Başka işlem sürüyor'))
    }
    const promise = this.start().then(async () => {
      if (this.#closed) return this.state
      if (this.#pending?.promise !== promise) throw new Error('Oturum değişti')
      const renewal = action === 'refresh' || action === 'authorize'
      const generation = this.#session
      if (!renewal) this.#publish(action)
      if (this.#closed) return this.state
      try {
        await call()
        if (this.#pending?.promise !== promise) throw new Error('Oturum değişti')
        if (renewal ? generation === this.#session : this.state.status === action) {
          if (action === 'logout') this.#publish('guest')
          else {
            this.#settle('guest')
            if (action === 'login' && this.state.authenticated) this.#signedOut = false
          }
        }
        return this.state
      } catch (reason) {
        if (this.#pending?.promise !== promise || this.#closed) throw new Error('Oturum değişti')
        if (action === 'refresh' || action === 'authorize') {
          this.#client.clearToken?.()
          this.#expire()
          throw new Error('Yeniden giriş gerekli')
        }
        this.#fail(reason)
        throw new Error('Kimlik işlemi tamamlanamadı')
      }
    }).finally(() => {
      if (this.#pending?.promise === promise) this.#pending = undefined
    })
    this.#pending = {action, promise, initiator}
    return promise
  }

  #baseOptions() {
    const options = this.#locale ? {redirectUri: this.#returnTo, locale:this.#locale} : {redirectUri: this.#returnTo}
    return this.#disclosure.empty ? options : {...options, scope: this.#disclosure.scope}
  }

  #entryOptions() {
    const options = this.#baseOptions()
    return this.#reauth ? {...options, prompt: 'login'} : options
  }

  // Turns keycloak-js's PKCE login URL into Keycloak 26's OIDC forgot-credentials endpoint.
  #forgotCredentialsUrl(loginUrl) {
    if (typeof loginUrl !== 'string') throw new Error('Geçersiz parola sıfırlama adresi')
    const url = new URL(loginUrl)
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/auth\/?$/.test(url.pathname) ||
        url.searchParams.get('redirect_uri') !== this.#returnTo) {
      throw new Error('Geçersiz parola sıfırlama adresi')
    }
    url.pathname = url.pathname.replace(/\/auth\/?$/, '/forgot-credentials')
    return url.href
  }

  #renew(action, minValidity) {
    if (this.#signedOut) return Promise.reject(new Error('Giriş gerekli'))
    if (this.#reauth) return Promise.reject(new Error('Yeniden giriş gerekli'))
    return this.#run(action, () => this.#client.updateToken(minValidity))
  }

  // Fails before any state change when neither the adapter nor the host can redirect.
  #redirect(method) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if ((this.#app || this.#extension) && ['login', 'register'].includes(method)) return null
    if (typeof this.#client[method] === 'function') return null
    if (method === 'resetPassword' && this.#navigate && typeof this.#client.createLoginUrl === 'function') return null
    return Promise.reject(new RedirectUnavailable())
  }

  async #openExtension(kind) {
    const options = {...this.#entryOptions(), redirectUri: this.#extension.returnTo}
    const build = kind === 'register'
      ? (typeof this.#client.createRegisterUrl === 'function'
          ? () => this.#client.createRegisterUrl(options)
          : typeof this.#client.createLoginUrl === 'function'
            ? () => this.#client.createLoginUrl({...options, action: 'register'})
            : null)
      : (typeof this.#client.createLoginUrl === 'function'
          ? () => this.#client.createLoginUrl(options)
          : null)
    if (!build) throw new Error('Tarayıcı eklentisi girişi desteklenmiyor')
    await this.#extension[RUN_FLOW](build)
  }

  [START_EXT](kind, initiator) {
    if (kind === 'register' && !this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    const missing = this.#redirect(kind)
    if (missing) return missing
    return this.#run(kind, async () => {
      await this.#openExtension(kind)
      if (kind === 'login' && this.#client.authenticated) this.#reauth = false
    }, initiator)
  }

  // Keycloak alone checks the password. This library never takes credentials,
  // so a direct password request gets no session and never reaches the adapter.
  #refuseCredentials(args) {
    if (args.length === 0 || args.every(arg => arg === undefined)) return null
    return Promise.reject(new Error('Doğrudan parola girişi kapalı'))
  }

  login(...args) {
    const refused = this.#refuseCredentials(args)
    if (refused) return refused
    const missing = this.#redirect('login')
    if (missing) return missing
    return this.#run('login', async () => {
      if (this.#app) return this.#openMobile('login')
      if (this.#extension) await this.#openExtension('login')
      else await this.#client.login(this.#entryOptions())
      if (this.#client.authenticated) this.#reauth = false
    })
  }
  // Keycloak shows its own account chooser. Only a newly issued token counts as a new choice.
  // A cancelled or failed choice keeps the old session, but the call reports no selection.
  switchAccount() {
    let selected = false
    return this.#run('switchAccount', async () => {
      const client = this.#client
      const token = client.token, parsed = client.tokenParsed
      try {
        await client.login({...this.#baseOptions(), prompt: 'select_account'})
      } catch {
        return
      }
      selected = client.authenticated === true && (client.token !== token || client.tokenParsed !== parsed)
      if (selected) this.#reauth = false
    }).then(state => {
      if (!selected || !state.authenticated) throw new Error('Hesap seçilmedi')
      this.#signedOut = false
      return state
    })
  }

  // The app reads the realm's identity providers outside the Keycloak adapter, for example from its own server.
  // Only enabled providers shown on the login page become options. Other fields never reach the view.
  async #visibleProviders() {
    if (this.#closed) throw new Error('İstemci kapalı')
    const list = this.#identityProviders ? await this.#identityProviders() : []
    const visible = new Map()
    for (const item of Array.isArray(list) ? list : []) {
      if (!item || item.enabled !== true || item.hideOnLogin === true) continue
      const alias = item.alias
      if (typeof alias !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(alias) || visible.has(alias)) continue
      const name = typeof item.displayName === 'string' ? item.displayName.trim() : ''
      visible.set(alias, name || alias)
    }
    return visible
  }

  async identityProviders() {
    const visible = await this.#visibleProviders()
    return Object.freeze([...visible].map(([alias, label]) => Object.freeze({label, action: 'idp:' + alias})))
  }

  // Sends the browser to Keycloak, which hands off to the chosen provider. No credentials pass through here.
  async loginWith(action) {
    const alias = typeof action === 'string' && action.startsWith('idp:') ? action.slice(4) : ''
    const visible = await this.#visibleProviders()
    if (!alias || !visible.has(alias)) throw new Error('Sağlayıcı kullanılamıyor')
    return this.#run('login', async () => {
      await this.#client.login({...this.#entryOptions(), idpHint: alias})
      if (this.#client.authenticated) this.#reauth = false
    })
  }

  register(...args) {
    const refused = this.#refuseCredentials(args)
    if (refused) return refused
    if (!this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    const missing = this.#redirect('register')
    if (missing) return missing
    return this.#run('register', () => {
      if (this.#app) return this.#openMobile('register')
      if (this.#extension) return this.#openExtension('register')
      return this.#client.register(this.#entryOptions())
    })
  }
  resetPassword() {
    if (!this.#resetPassword) return Promise.reject(new Error('Parola sıfırlama kapalı'))
    const missing = this.#redirect('resetPassword')
    if (missing) return missing
    return this.#run('resetPassword', async () => {
      const options = this.#baseOptions()
      if (typeof this.#client.resetPassword === 'function') {
        await this.#client.resetPassword(options)
        return
      }
      const target = this.#forgotCredentialsUrl(await this.#client.createLoginUrl(options))
      if (this.#closed || !this.#navigate) return
      await this.#navigate(target)
    })
  }

  #go(target) {
    const navigate = this.#navigate
    if (!navigate) throw new Error('Yönlendirici bulunamadı')
    return navigate(target)
  }

  // Keycloak's own account console for this realm. Its back link returns to the registered client.
  async #accountUrl() {
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.clientId !== 'string' || !client.clientId) throw new Error('Geçersiz hesap adresi')
    const expected = new URL(base + '/realms/' + encodeURIComponent(client.realm) + '/account')
    const raw = typeof client.createAccountUrl === 'function'
      ? await client.createAccountUrl({redirectUri: this.#returnTo})
      : expected.href + '?referrer=' + encodeURIComponent(client.clientId) +
        '&referrer_uri=' + encodeURIComponent(this.#returnTo)
    if (typeof raw !== 'string') throw new Error('Geçersiz hesap adresi')
    const url = new URL(raw)
    if (url.username || url.password || url.hash || url.origin !== expected.origin ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        url.pathname.replace(/\/+$/, '') !== expected.pathname ||
        url.searchParams.get('referrer') !== client.clientId ||
        url.searchParams.get('referrer_uri') !== this.#returnTo) {
      throw new Error('Geçersiz hesap adresi')
    }
    return url.href
  }

  // Opens Keycloak's account screen. Without a live sign-in the user is sent to Keycloak login first.
  account() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending) {
      if (this.#pending.action === 'account') return this.#pending.promise
      return Promise.reject(new Error('Başka işlem sürüyor'))
    }
    const promise = this.start().then(async () => {
      if (this.#closed) return this.state
      if (!this.state.authenticated) {
        if (this.#pending?.promise === promise) this.#pending = undefined
        return this.login()
      }
      const ticket = this.ticket()
      let target
      try { target = await this.#accountUrl() } catch { throw new Error('Hesap ekranı açılamadı') }
      if (this.#closed || !this.isCurrent(ticket)) throw new Error('Oturum değişti')
      try { await this.#go(target) } catch { throw new Error('Hesap ekranı açılamadı') }
      return this.state
    }).finally(() => {
      if (this.#pending?.promise === promise) this.#pending = undefined
    })
    this.#pending = {action: 'account', promise}
    return promise
  }
  refresh() { return this.#renew('refresh', 30) }
  // Call before every protected action. The forced refresh lets Keycloak check and reset its idle limit.
  authorize() {
    if (!this.#reauth && (!this.#client.authenticated || this.state.status === 'unverified' || this.state.status === 'rejected')) return Promise.reject(new Error('Giriş gerekli'))
    return this.#renew('authorize', -1).then(state => {
      if (!state.authenticated || !this.state.authenticated) throw new Error('Giriş gerekli')
      return this.state
    })
  }

  // A requested address is used only when it exactly matches a registered one. Anything else goes home.
  #logoutTarget(requested) {
    if (typeof requested !== 'string') return this.#returnTo
    try {
      const href = registeredAddress(requested)
      return this.#logoutTargets.includes(href) ? href : this.#returnTo
    } catch {
      return this.#returnTo
    }
  }

  // Ends only this device's Keycloak session via a registered post-logout address.
  logout(requested) {
    const target = this.#logoutTarget(requested)
    this.#signedOut = true
    if (!this.#closed && this.#pending?.action !== 'logout') this.#publish('logout')
    return this.#run('logout', async () => {
      this.#session++
      try {
        await this.#client.logout({redirectUri: target})
      } finally {
        this.#client.clearToken?.()
      }
    })
  }

  // Applies a session event from another client or tab. Returns false and changes nothing
  // when the event's version or content is not recognized.
  receive(event) {
    if (this.#closed) return false
    const decoded = decodeSessionEvent(event)
    if (!decoded) return false
    if (decoded.kind === 'ended') {
      this.#signedOut = true
      try { this.#client.clearToken?.() } catch {}
      this.#publish('guest')
    } else {
      this.#expire()
    }
    return true
  }

  // Opaque marker for the current sign-in. It changes when the session ends.
  ticket() { return this.state.authenticated ? this.#session : undefined }
  isCurrent(ticket) { return ticket !== undefined && this.ticket() === ticket }
  close() {
    if (this.#closed) return
    this.#closed = true
    this.#navigate = undefined
    this.#appState = undefined
    this.#extension?.[CLEAR]({closed: true, abortActive: true})
    this.#identity = null
    this.#shared = null
    verifiedProfiles.delete(this)
    this.#state = Object.freeze({status: 'closed', authenticated: false})
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    // Release only this instance's callbacks. A later owner of the adapter keeps its own.
    for (const key of HOOKS) if (this.#client[key] === this.#hooks[key]) this.#client[key] = undefined
    if (owners.get(this.#client) === this) owners.delete(this.#client)
    this.#errorCode = undefined
    for (const listener of listeners) listener(this.#state)
  }
}

// Selects a registered extension return path and delivers the sign-in result only to the initiator.
export class BrowserExtension {
  #id
  #returnTo
  #redirects
  #launchWebAuthFlow
  #openAuth
  #resume
  #auth = null
  #flow = null
  #activeRequest = null
  #results = new Map()
  #closed = false

  constructor({id, redirects, launchWebAuthFlow, openAuth, resume} = {}) {
    if (!BrowserExtension.#validId(id)) throw new TypeError('Geçersiz eklenti kimliği')
    if (typeof resume !== 'function' ||
        (launchWebAuthFlow !== undefined && typeof launchWebAuthFlow !== 'function') ||
        (openAuth !== undefined && typeof openAuth !== 'function') ||
        (launchWebAuthFlow === undefined && openAuth === undefined)) {
      throw new TypeError('Geçersiz tarayıcı eklentisi')
    }
    const registry = BrowserExtension.#parseRedirects(redirects)
    if (!registry.has(id)) throw new TypeError('İzinsiz eklenti kimliği')
    this.#id = id
    this.#redirects = registry
    this.#returnTo = registry.get(id)
    this.#launchWebAuthFlow = launchWebAuthFlow
    this.#openAuth = openAuth
    this.#resume = resume
  }

  get id() { return this.#id }
  get returnTo() { return this.#returnTo }

  static #validId(id) {
    return typeof id === 'string' && id.length > 0 && !/[\s/?#:\\]/.test(id)
  }

  static #baseHref(url) {
    const clean = new URL(url.href)
    clean.search = ''
    clean.hash = ''
    return clean.href
  }

  static #parseRedirect(extId, rawUrl) {
    const fail = () => { throw new TypeError('Geçersiz eklenti dönüş adresi') }
    if (!BrowserExtension.#validId(extId) || typeof rawUrl !== 'string') fail()
    let url
    try { url = new URL(rawUrl) } catch { fail() }
    if (url.username || url.password || url.search || url.hash ||
        url.pathname.split('/').includes('..')) fail()
    if (url.protocol === 'https:') {
      if (!url.hostname) fail()
      const host = url.hostname.toLowerCase()
      if (host === 'chromiumapp.org' || host.endsWith('.chromiumapp.org')) {
        const sub = host.slice(0, -'.chromiumapp.org'.length)
        if (!sub || sub.includes('.') || sub !== extId.toLowerCase()) fail()
      }
    } else if (url.protocol === 'chrome-extension:') {
      if (!url.hostname || url.port || !url.pathname.startsWith('/') ||
          url.hostname.toLowerCase() !== extId.toLowerCase()) fail()
    } else if (url.protocol === 'moz-extension:' || url.protocol === 'safari-web-extension:') {
      if (!url.hostname || url.port || !url.pathname.startsWith('/')) fail()
    } else {
      fail()
    }
    return url.href
  }

  static #parseRedirects(redirects) {
    if (!redirects || typeof redirects !== 'object' || Array.isArray(redirects)) {
      throw new TypeError('Geçersiz eklenti dönüş adresi')
    }
    const entries = redirects instanceof Map ? [...redirects.entries()] : Object.entries(redirects)
    if (entries.length === 0) throw new TypeError('Geçersiz eklenti dönüş adresi')
    const map = new Map()
    const seen = new Set()
    for (const [extId, rawUrl] of entries) {
      if (map.has(extId)) throw new TypeError('Geçersiz eklenti dönüş adresi')
      const href = BrowserExtension.#parseRedirect(extId, rawUrl)
      if (seen.has(href)) throw new TypeError('Geçersiz eklenti dönüş adresi')
      seen.add(href)
      map.set(extId, href)
    }
    return map
  }

  static selectReturnTo(id, redirects) {
    if (!BrowserExtension.#validId(id)) throw new TypeError('Geçersiz eklenti kimliği')
    const registry = BrowserExtension.#parseRedirects(redirects)
    const selected = registry.get(id)
    if (!selected) throw new Error('İzinsiz eklenti kimliği')
    return selected
  }

  static #checkAuthUrl(rawUrl, redirectUri) {
    const fail = () => { throw new Error('Geçersiz giriş adresi') }
    if (typeof rawUrl !== 'string') fail()
    let url
    try { url = new URL(rawUrl) } catch { fail() }
    const params = url.searchParams
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/(auth|registrations)\/?$/.test(url.pathname) ||
        params.get('redirect_uri') !== redirectUri || params.get('response_type') !== 'code' ||
        params.get('code_challenge_method') !== 'S256' || !params.get('code_challenge') || !params.get('state')) {
      fail()
    }
    return url
  }

  static #checkCallbackUrl(rawUrl, redirectUri, expectedState) {
    const fail = () => { throw new Error('Geçersiz eklenti dönüşü') }
    if (typeof rawUrl !== 'string') fail()
    let url
    try { url = new URL(rawUrl) } catch { fail() }
    if (url.username || url.password || (url.search && url.hash) ||
        BrowserExtension.#baseHref(url) !== redirectUri) fail()
    const rawParams = url.hash ? url.hash.slice(1) : url.search.slice(1)
    const params = new URLSearchParams(rawParams)
    if (params.getAll('state').length !== 1 || params.get('state') !== expectedState) fail()
    const hasCode = params.has('code')
    const hasError = params.has('error')
    if (hasCode === hasError) fail()
    if (hasCode && (params.getAll('code').length !== 1 || !params.get('code'))) fail()
    if (hasError && (params.getAll('error').length !== 1 || !params.get('error'))) fail()
    return {href: url.href, hasCode}
  }

  [ATTACH](auth) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (this.#auth && this.#auth !== auth) throw new TypeError('Eklenti başka istemciye bağlı')
    this.#auth = auth
  }

  [CLEAR]({closed = false, abortActive = false} = {}) {
    if (abortActive || closed) {
      this.cancel()
      this.#results.clear()
      this.#activeRequest = null
    } else {
      for (const [key, entry] of this.#results) {
        if (!entry.pending) this.#results.delete(key)
      }
    }
    if (closed) {
      this.#closed = true
      this.#launchWebAuthFlow = undefined
      this.#openAuth = undefined
      this.#resume = undefined
    }
  }

  async [RUN_FLOW](createUrl) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (this.#flow) throw new Error('Başka işlem sürüyor')
    const flow = {done: false, state: undefined, resolve: undefined}
    this.#flow = flow
    try {
      const authUrl = BrowserExtension.#checkAuthUrl(await createUrl(), this.#returnTo)
      if (this.#closed || flow.done) return false
      flow.state = authUrl.searchParams.get('state')
      const context = Object.freeze({extensionId: this.#id, redirectUri: this.#returnTo})
      let verified
      if (this.#launchWebAuthFlow) {
        const callbackUrl = await this.#launchWebAuthFlow(authUrl.href, context)
        if (this.#closed || flow.done) return false
        verified = BrowserExtension.#checkCallbackUrl(callbackUrl, this.#returnTo, flow.state)
      } else {
        const wait = new Promise(resolve => { flow.resolve = resolve })
        await this.#openAuth(authUrl.href, context)
        if (this.#closed) return false
        verified = await wait
        if (this.#closed || verified?.cancelled) return false
      }
      flow.done = true
      if (!verified.hasCode) return false
      await this.#resume(verified.href)
      return true
    } finally {
      flow.done = true
      if (this.#flow === flow) this.#flow = null
    }
  }

  static #sameInitiator(expected, actual) {
    if (expected === actual) return true
    if (!expected || !actual || expected.id !== actual.id) return false
    const keys = ['origin', 'url', 'frameId', 'documentId', 'contextId']
    const hasContext = keys.some(key => expected[key] !== undefined || actual[key] !== undefined) ||
      expected.tab?.id !== undefined || actual.tab?.id !== undefined
    if (!hasContext) return false
    for (const key of keys) {
      if (expected[key] !== actual[key]) return false
    }
    return expected.tab?.id === actual.tab?.id
  }

  isAllowedSender(sender) {
    if (!sender || typeof sender !== 'object') return false
    const senderId = sender.id
    return typeof senderId === 'string' && senderId === this.#id && this.#redirects.has(senderId)
  }

  assertSender(sender) {
    if (!this.isAllowedSender(sender)) throw new Error('İzinsiz eklenti kimliği')
  }

  #ensureReady(sender) {
    if (this.#closed) throw new Error('İstemci kapalı')
    this.assertSender(sender)
    if (!this.#auth) throw new Error('Eklenti istemciye bağlı değil')
  }

  #snapshot() {
    return Object.freeze({
      extensionId: this.#id,
      redirectUri: this.#returnTo,
      status: this.#auth.state.status,
      authenticated: this.#auth.state.authenticated,
      identity: this.#auth.identity,
    })
  }

  async signIn(sender, {deliver} = {}) {
    this.#ensureReady(sender)
    if (deliver !== undefined && typeof deliver !== 'function') {
      throw new TypeError('Geçersiz sonuç alıcısı')
    }
    await this.#auth[START_EXT]('login', sender)
    if (this.#closed) throw new Error('İstemci kapalı')
    const result = this.#snapshot()
    if (deliver) await deliver(result)
    return result
  }

  async register(sender, {deliver} = {}) {
    this.#ensureReady(sender)
    if (deliver !== undefined && typeof deliver !== 'function') {
      throw new TypeError('Geçersiz sonuç alıcısı')
    }
    await this.#auth[START_EXT]('register', sender)
    if (this.#closed) throw new Error('İstemci kapalı')
    const result = this.#snapshot()
    if (deliver) await deliver(result)
    return result
  }

  async beginSignIn(sender) {
    this.#ensureReady(sender)
    if (this.#flow || this.#activeRequest) throw new Error('Başka işlem sürüyor')
    const requestId = globalThis.crypto.randomUUID()
    this.#activeRequest = requestId
    const entry = {initiator: sender, pending: true, ticket: undefined, outcome: undefined}
    entry.outcome = this.signIn(sender).then(
      value => {
        entry.pending = false
        entry.ticket = this.#auth?.ticket()
        return {ok: true, value}
      },
      error => {
        entry.pending = false
        return {ok: false, error}
      },
    ).finally(() => {
      if (this.#activeRequest === requestId) this.#activeRequest = null
    })
    this.#results.set(requestId, entry)
    return Object.freeze({requestId})
  }

  async takeResult(requestId, sender) {
    this.#ensureReady(sender)
    if (typeof requestId !== 'string' || !requestId) {
      throw new Error('Sonuç yalnız isteği başlatana verilir')
    }
    const entry = this.#results.get(requestId)
    if (!entry || !BrowserExtension.#sameInitiator(entry.initiator, sender)) {
      throw new Error('Sonuç yalnız isteği başlatana verilir')
    }
    const settled = await entry.outcome
    if (this.#closed) throw new Error('İstemci kapalı')
    if (this.#results.get(requestId) !== entry) throw new Error('Oturum değişti')
    this.#results.delete(requestId)
    if (!settled.ok) throw settled.error
    if (settled.value.authenticated && !this.#auth.isCurrent(entry.ticket)) {
      throw new Error('Oturum değişti')
    }
    return settled.value
  }

  async complete(callbackUrl, sender) {
    this.#ensureReady(sender)
    const flow = this.#flow
    if (!flow || flow.done || !flow.resolve) {
      throw new Error('Bekleyen eklenti girişi yok')
    }
    const verified = BrowserExtension.#checkCallbackUrl(callbackUrl, this.#returnTo, flow.state)
    flow.done = true
    if (this.#flow === flow) this.#flow = null
    flow.resolve(verified)
    return Object.freeze({accepted: true})
  }

  cancel(sender) {
    if (sender !== undefined) this.assertSender(sender)
    const flow = this.#flow
    if (!flow || flow.done) return false
    flow.done = true
    if (this.#flow === flow) this.#flow = null
    flow.resolve?.({cancelled: true})
    return true
  }

  async session(sender) {
    this.#ensureReady(sender)
    await this.#auth.start()
    return this.#snapshot()
  }

  async handleMessage(message, sender) {
    this.#ensureReady(sender)
    if (!message || typeof message !== 'object') throw new TypeError('Geçersiz eklenti isteği')
    const kind = message.type ?? message.action
    switch (kind) {
      case 'login': return this.signIn(sender)
      case 'register': return this.register(sender)
      case 'beginLogin': return this.beginSignIn(sender)
      case 'takeResult': return this.takeResult(message.requestId, sender)
      case 'callback': return this.complete(message.url, sender)
      case 'cancel': return Object.freeze({cancelled: this.cancel(sender)})
      case 'session': return this.session(sender)
      case 'logout':
        await this.#auth.logout()
        return this.#snapshot()
      default:
        throw new TypeError('Geçersiz eklenti isteği')
    }
  }
}

// Projects only permitted display fields onto the screen, separate from session state and tokens.
export class ProfileSummary {
  #auth
  #allow
  #view = null
  #listeners = new Set()
  #unsubscribe
  #closed = false

  constructor(auth, permissions = {}) {
    if (!(auth instanceof Idpass)) throw new TypeError('Geçersiz kimlik istemcisi')
    this.#auth = auth
    this.#allow = parseProfilePermissions(permissions)
    this.#unsubscribe = auth.subscribe(state => {
      if (this.#closed) return
      this.#sync(state.authenticated ? verifiedProfiles.get(this.#auth) ?? null : null)
    })
  }

  get permissions() { return this.#allow }

  get view() { return this.#view }

  #sync(claims) {
    const next = projectProfile(claims, this.#allow)
    if (sameProfileView(this.#view, next)) return
    this.#view = next
    for (const listener of [...this.#listeners]) listener(this.#view)
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('Profil özeti kapalı')
    this.#listeners.add(listener)
    listener(this.#view)
    return () => this.#listeners.delete(listener)
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    const hadView = this.#view !== null
    this.#view = null
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    if (hadView) {
      for (const listener of listeners) listener(null)
    }
  }
}

// Holds a protected page's content only while the session that loaded it is live.
export class ProtectedPage {
  #auth
  #load
  #content = null
  #listeners = new Set()

  constructor(auth, load) {
    this.#auth = auth
    this.#load = load
    auth.subscribe(state => { if (!state.authenticated) this.clear() })
  }

  get content() { return this.#content }

  subscribe(listener) {
    this.#listeners.add(listener)
    listener(this.#content)
    return () => this.#listeners.delete(listener)
  }

  clear() {
    if (this.#content === null) return
    this.#content = null
    for (const listener of [...this.#listeners]) listener(null)
  }

  async open() {
    await this.#auth.start()
    if (this.#auth.ticket() === undefined) {
      this.clear()
      if (['guest', 'expired'].includes(this.#auth.state.status)) await this.#auth.login()
      return null
    }
    await this.#auth.authorize()
    const ticket = this.#auth.ticket()
    if (ticket === undefined) return null
    const content = await this.#load()
    if (!this.#auth.isCurrent(ticket)) {
      this.clear()
      return null
    }
    this.#content = content
    for (const listener of [...this.#listeners]) listener(content)
    return content
  }
}

// Binds a separate visual theme configuration to Idpass without coupling theme switches to the sign-in lifecycle.
export class AuthView {
  static #ACTIONS = new Set(['start', 'login', 'register', 'resetPassword', 'refresh', 'authorize', 'logout'])

  #auth
  #catalog = null
  #theme
  #model
  #unsubscribe
  #listeners = new Set()
  #closed = false

  constructor(auth, themeOptions) {
    if (!(auth instanceof Idpass)) throw new TypeError('Geçersiz kimlik istemcisi')
    this.#auth = auth

    if (themeOptions === undefined) {
      this.#catalog = ThemeCatalog.DEFAULT
      this.#theme = ThemeConfig.LIGHT
    } else if (themeOptions instanceof ThemeCatalog) {
      this.#catalog = themeOptions
      this.#theme = themeOptions.get(themeOptions.has('light') ? 'light' : themeOptions.names()[0])
    } else if (themeOptions instanceof ThemeConfig) {
      this.#theme = themeOptions
    } else if (typeof themeOptions === 'string') {
      this.#catalog = ThemeCatalog.DEFAULT
      const normalized = themeOptions.trim().toLowerCase()
      this.#theme = this.#catalog.has(normalized) ? this.#catalog.get(normalized) : ThemeConfig.from(themeOptions)
    } else if (isPlainObject(themeOptions) && Object.hasOwn(themeOptions, 'themes')) {
      if (Object.hasOwn(themeOptions, 'status') || Object.hasOwn(themeOptions, 'authenticated')) {
        throw new TypeError('Tema yapılandırması oturum veya gizli veri taşıyamaz')
      }
      this.#catalog = themeOptions.themes instanceof ThemeCatalog
        ? themeOptions.themes
        : new ThemeCatalog(themeOptions.themes)
      const initial = themeOptions.theme ?? (this.#catalog.has('light') ? 'light' : this.#catalog.names()[0])
      this.#theme = this.#resolveTheme(initial)
    } else {
      this.#theme = ThemeConfig.from(themeOptions)
    }

    this.#model = this.#buildModel()
    this.#unsubscribe = auth.subscribe(state => this.#sync(state))
  }

  #resolveTheme(next) {
    if (next instanceof ThemeConfig) return next
    if (typeof next === 'string') {
      return this.#catalog ? this.#catalog.get(next) : ThemeConfig.from(next)
    }
    return ThemeConfig.from(next)
  }

  #buildModel() {
    return Object.freeze({
      state: this.#auth.state,
      theme: this.#theme,
      actions: this.#auth.actions,
    })
  }

  #sync(nextState) {
    if (this.#closed) return
    const prevState = this.#model.state
    const sameState = prevState.status === nextState.status && prevState.authenticated === nextState.authenticated
    const sameActions = this.#model.actions === this.#auth.actions
    if (prevState === nextState && sameActions) return
    this.#model = this.#buildModel()
    if (sameState && sameActions) return
    for (const listener of [...this.#listeners]) listener(this.#model)
  }

  get state() { return this.#auth.state }
  get theme() { return this.#theme }
  get actions() { return this.#auth.actions }
  get model() { return this.#model }
  get closed() { return this.#closed }

  can(action) {
    return !this.#closed && this.#auth.actions.includes(action)
  }

  setTheme(next) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    const resolved = this.#resolveTheme(next)
    if (ThemeConfig.equals(this.#theme, resolved)) return this.#theme
    this.#theme = resolved
    this.#model = this.#buildModel()
    for (const listener of [...this.#listeners]) listener(this.#model)
    return this.#theme
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz abone')
    this.#listeners.add(listener)
    listener(this.#model)
    return () => this.#listeners.delete(listener)
  }

  run(action) {
    if (this.#closed) return Promise.reject(new Error('Görünüm kapalı'))
    if (arguments.length > 1) return Promise.reject(new TypeError('Arayüz parola veya kimlik bilgisi almaz'))
    if (!AuthView.#ACTIONS.has(action)) return Promise.reject(new RangeError('Bilinmeyen eylem'))
    if (action === 'start') return this.#auth.start()
    if (!this.can(action) && this.state.status !== action) {
      return Promise.reject(new Error('Bu durumda eylem kullanılamaz'))
    }
    return this.#auth[action]()
  }

  #invoke(action, argCount) {
    if (argCount > 0) return Promise.reject(new TypeError('Arayüz parola veya kimlik bilgisi almaz'))
    return this.run(action)
  }

  start() { return this.#invoke('start', arguments.length) }
  login() { return this.#invoke('login', arguments.length) }
  register() { return this.#invoke('register', arguments.length) }
  resetPassword() { return this.#invoke('resetPassword', arguments.length) }
  refresh() { return this.#invoke('refresh', arguments.length) }
  authorize() { return this.#invoke('authorize', arguments.length) }
  logout() { return this.#invoke('logout', arguments.length) }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    this.#listeners.clear()
  }
}
