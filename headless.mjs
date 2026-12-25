import {accountOrigin} from './account-origin.mjs'
import {LoginTimings, LoginLoadTrial} from './timings.mjs'
import {ProviderOutages} from './outages.mjs'
import {LoginLimit} from './login-limit.mjs'
import {RefreshRate} from './refresh-rate.mjs'
import {SecondFactorPolicy} from './second-factor.mjs'
import {GroupRoles} from './group-roles.mjs'
import {LoginHelp} from './login-help.mjs'
import {EnterpriseRegistry} from './enterprise.mjs'
import {DirectoryAccounts} from './directory.mjs'
import {DomainLogin} from './domain-login.mjs'
import {
  ConfigChangeSummary,
  MemoryConfigChangeLog,
  IdentityConfigManager,
  IdentityConfigGateway,
  IdentityConfigPanel,
  identityConfigHandler,
} from './config-audit.mjs'
export {
  LoginTimings,
  LoginLoadTrial,
  LoginLimit,
  RefreshRate,
  SecondFactorPolicy,
  GroupRoles,
  LoginHelp,
  EnterpriseRegistry,
  DirectoryAccounts,
  DomainLogin,
  ConfigChangeSummary,
  MemoryConfigChangeLog,
  IdentityConfigManager,
  IdentityConfigGateway,
  IdentityConfigPanel,
  identityConfigHandler,
}
// Keycloak's required action that registers a passkey. The private key stays on the user's device.
const PASSKEY_TYPE = 'webauthn-passwordless'
const PASSKEY_ACTION = 'webauthn-register-passwordless'
const PASSKEY_ID = /^[A-Za-z0-9_-]{1,64}$/
// Keycloak sets the wait after failed sign-ins. The adapter passes it as error.retryAfter
// (seconds) or as a Retry-After header. The text never names the account or the provider error.
const MAX_WAIT_SECONDS = 86_400

export class RetryWait {
  static TEXT = {
    tr: (n, unit) => `Çok sayıda deneme yaptınız. ${n} ${unit === 's' ? 'saniye' : 'dakika'} bekleyin. Sonra yeniden deneyin.`,
    en: (n, unit) => `Too many attempts. Wait ${n} ${unit === 's' ? (n === 1 ? 'second' : 'seconds') : (n === 1 ? 'minute' : 'minutes')}. Then try again.`,
  }

  // Returns whole seconds, or undefined when the failure carries no usable wait.
  static read(failure, now) {
    if (!failure || typeof failure !== 'object') return undefined
    let raw = failure.retryAfter
    if (raw === undefined) {
      const headers = failure.headers ?? failure.response?.headers
      try { raw = typeof headers?.get === 'function' ? headers.get('retry-after') : undefined } catch { raw = undefined }
    }
    let seconds
    if (typeof raw === 'number') seconds = raw
    else if (typeof raw === 'string' && /^\s*\d+\s*$/.test(raw)) seconds = Number(raw)
    else if (typeof raw === 'string' && raw.trim()) {
      const date = Date.parse(raw)
      if (Number.isFinite(date)) seconds = (date - now) / 1000
    }
    if (!Number.isFinite(seconds) || seconds <= 0) return undefined
    return Math.min(Math.ceil(seconds), MAX_WAIT_SECONDS)
  }

  static text(seconds, locale) {
    const format = RetryWait.TEXT[locale] ?? RetryWait.TEXT.tr
    return seconds < 120 ? format(seconds, 's') : format(Math.ceil(seconds / 60), 'm')
  }
}
// Keycloak answers error=access_denied when the person cancels at the provider screen.
// keycloak-js hands that answer over as a plain {error} object.
const isCancellation = reason => reason !== null && typeof reason === 'object' && reason.error === 'access_denied'

// The host gave no way to send the browser to Keycloak.
export class RedirectUnavailable extends Error {
  constructor() {
    super('Yönlendirme desteği yok. Keycloak sayfasına gitmek için navigate seçeneğini verin.')
    this.name = 'RedirectUnavailable'
    this.code = 'IDPASS_NO_REDIRECT'
  }
}

// Raised when a live session cannot be confirmed because the session store or provider is temporarily unreachable.
export class SessionStoreUnavailable extends Error {
  constructor() {
    super('Oturum doğrulanamadı. Hizmet şu anda yanıt vermiyor.')
    this.name = 'SessionStoreUnavailable'
    this.code = 'SESSION_STORE_UNAVAILABLE'
    this.transient = true
  }
}

const AUTH_FAILURE_CODES = new Set([
  'invalid_grant', 'invalid_token', 'session_expired', 'expired_code', 'token_expired',
  'login_required', 'interaction_required', 'consent_required', 'account_selection_required',
  'unauthorized_client', 'invalid_client', 'access_denied', 'user_disabled', 'account_disabled',
])
const OUTAGE_FAILURE_CODES = new Set([
  'temporarily_unavailable', 'server_error', 'service_unavailable',
  'session_store_unavailable', 'store_unavailable',
])
const NETWORK_FAILURE_CODES = new Set([
  'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN',
  'EHOSTUNREACH', 'ENETUNREACH', 'EPIPE',
  'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_SOCKET',
])

// Separates definitive authentication/session rejections from temporary session-store or network outages.
// Ambiguous or unknown failures always classify as 'auth' (fail-closed).
export class SessionVerification {
  static classify(reason) {
    if (reason === null || reason === undefined) {
      return Object.freeze({kind: 'auth', retryable: false})
    }
    const status = typeof reason === 'object'
      ? (reason.status ?? reason.response?.status ?? reason.cause?.status)
      : undefined
    if (Number.isInteger(status) && (status === 400 || status === 401 || status === 403)) {
      return Object.freeze({kind: 'auth', retryable: false})
    }
    const rawCode = typeof reason === 'string'
      ? reason
      : (typeof reason === 'object' ? (reason.error ?? reason.code) : undefined)
    const normalizedCode = typeof rawCode === 'string' ? rawCode.trim().toLowerCase() : ''
    if (normalizedCode && AUTH_FAILURE_CODES.has(normalizedCode)) {
      return Object.freeze({kind: 'auth', retryable: false})
    }

    if (reason instanceof SessionStoreUnavailable) {
      return Object.freeze({kind: 'outage', retryable: true})
    }
    if (typeof reason === 'object' && (reason.transient === true || reason.temporary === true)) {
      return Object.freeze({kind: 'outage', retryable: true})
    }
    const errorName = typeof reason === 'object' && typeof reason.name === 'string' ? reason.name : ''
    if (errorName === 'NoReadyServer' || errorName === 'TimeoutError' || errorName === 'AbortError') {
      return Object.freeze({kind: 'outage', retryable: true})
    }
    if (Number.isInteger(status) && (status === 408 || (status >= 500 && status <= 599))) {
      return Object.freeze({kind: 'outage', retryable: true})
    }
    if (normalizedCode && OUTAGE_FAILURE_CODES.has(normalizedCode)) {
      return Object.freeze({kind: 'outage', retryable: true})
    }
    for (const candidate of [
      typeof reason === 'object' ? reason.code : undefined,
      typeof reason === 'object' ? reason.cause?.code : undefined,
    ]) {
      if (typeof candidate === 'string' && NETWORK_FAILURE_CODES.has(candidate.trim().toUpperCase())) {
        return Object.freeze({kind: 'outage', retryable: true})
      }
    }
    if (reason instanceof TypeError &&
        /^(?:fetch failed|failed to fetch|networkerror\b|load failed)/i.test(reason.message ?? '')) {
      return Object.freeze({kind: 'outage', retryable: true})
    }
    return Object.freeze({kind: 'auth', retryable: false})
  }

  static isTemporaryOutage(reason) {
    return SessionVerification.classify(reason).kind === 'outage'
  }

  static isVerificationFailure(reason) {
    return SessionVerification.classify(reason).kind === 'auth'
  }
}

// Known Keycloak error codes map to plain texts. Provider details never reach the screen.
const SESSION_CODES = ['session_expired', 'invalid_grant', 'expired_code', 'token_expired', 'login_required']
const TEXTS = Object.freeze({
  tr: Object.freeze({
    session_expired: 'Oturumunuzun süresi doldu. Devam etmek için yeniden giriş yapın.',
    access_denied: 'Giriş tamamlanmadı. İsterseniz yeniden deneyin.',
    temporarily_unavailable: 'Giriş hizmeti şu anda yanıt vermiyor. Biraz sonra yeniden deneyin.',
    offline: 'İnternet bağlantısı kesildi. Bağlantı gelince oturumunuz yeniden denetlenecek.',
    unknown: 'Bir sorun oluştu. Lütfen yeniden deneyin.',
  }),
  en: Object.freeze({
    session_expired: 'Your session has expired. Sign in again to continue.',
    access_denied: 'Sign-in was not completed. You can try again.',
    temporarily_unavailable: 'The sign-in service is not responding. Try again shortly.',
    offline: 'The connection was lost. Your session will be checked again when it returns.',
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
const DIAGNOSTIC_CODES = new Set([
  'temporarily_unavailable', 'invalid_request', 'invalid_client', 'invalid_grant',
  'access_denied', 'server_error', 'login_required', 'interaction_required', 'invalid_scope',
])
const TRANSACTION_UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i

// Never pass the original error, callback address, headers or server text to the sink.
function logFailure(sink, reason) {
  if (!sink) return
  try {
    const code = errorCode(reason)
    const entry = {code: DIAGNOSTIC_CODES.has(code) ? code : 'unknown_error'}
    const id = reason?.transactionId
    if (typeof id === 'string' && TRANSACTION_UUID.test(id)) entry.transactionId = id
    Promise.resolve(sink(Object.freeze(entry))).catch(() => {})
  } catch {
    // An unavailable log sink must not alter the authentication result.
  }
}

// A sign-in that succeeds keeps only its result and the Keycloak token id (jti).
// Keycloak writes the same id to its token events, so the request can be traced.
// Session ids, tokens and claims never reach the sink.
const TOKEN_ID = /^(?:[a-z]{1,16}:)?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i
function logSuccess(sink, tokenParsed) {
  if (!sink) return
  try {
    const entry = {code: 'login_succeeded'}
    const id = typeof tokenParsed?.jti === 'string' ? TOKEN_ID.exec(tokenParsed.jti)?.[1] : undefined
    if (id) entry.transactionId = id
    Promise.resolve(sink(Object.freeze(entry))).catch(() => {})
  } catch {
    // An unavailable log sink must not alter the authentication result.
  }
}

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

const OPERATION_NAME = /^[a-z][a-z0-9-]{0,63}$/
const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const MAX_AUTH_AGE_SECONDS = 604_800
const ACR_VALUE = /^[A-Za-z0-9._:/-]{1,128}$/
const AMR_VALUE = /^[A-Za-z0-9._:-]{1,64}$/
const CREDENTIAL_FIELD = /^(?:password|passcode|secret|clientsecret|token|accesstoken|idtoken|refreshtoken|code|otp|username|email)$/i

function hasCredentialField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.keys(value).some(key => CREDENTIAL_FIELD.test(key.replace(/[_-\s]/g, '')))
}

function hasThemeField(value) {
  return Boolean(value && typeof value === 'object' && (Object.hasOwn(value, 'theme') || Object.hasOwn(value, 'tokens')))
}

function parseOrganizationKey(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz kurum anahtarı')
  const key = value.trim()
  if (!key || key === 'default' || !ORGANIZATION_ID.test(key)) {
    throw new TypeError('Geçersiz kurum anahtarı')
  }
  return key
}

function validateMaxAgeSeconds(value, message = 'Geçersiz doğrulama tazelik süresi') {
  if (!Number.isInteger(value) || value < 1 || value > MAX_AUTH_AGE_SECONDS) {
    throw new TypeError(message)
  }
  return value
}

// Immutable verification requirement for a sensitive operation (fresh auth_time, ACR/LoA and/or AMR).
export class VerificationLevel {
  constructor({maxAge, acr, amr} = {}) {
    if (hasCredentialField(arguments[0])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    let resolvedMaxAge
    if (maxAge !== undefined) {
      resolvedMaxAge = validateMaxAgeSeconds(maxAge)
    }

    let resolvedAcr = []
    if (acr !== undefined) {
      const list = typeof acr === 'string' ? [acr] : (Array.isArray(acr) ? acr : null)
      if (!list || list.length === 0) throw new TypeError('Geçersiz doğrulama düzeyi')
      const seen = new Set()
      for (const item of list) {
        if (typeof item !== 'string' || !ACR_VALUE.test(item.trim())) {
          throw new TypeError('Geçersiz doğrulama düzeyi')
        }
        seen.add(item.trim())
      }
      resolvedAcr = [...seen]
    }

    let resolvedAmr = []
    if (amr !== undefined) {
      if (!Array.isArray(amr) || amr.length === 0) throw new TypeError('Geçersiz doğrulama yöntemi')
      const seen = new Set()
      for (const item of amr) {
        if (typeof item !== 'string' || !AMR_VALUE.test(item.trim())) {
          throw new TypeError('Geçersiz doğrulama yöntemi')
        }
        seen.add(item.trim())
      }
      resolvedAmr = [...seen]
    }

    if (resolvedMaxAge === undefined && resolvedAcr.length === 0 && resolvedAmr.length === 0) {
      throw new TypeError('En az bir doğrulama koşulu gerekli')
    }

    this.maxAge = resolvedMaxAge
    this.acr = Object.freeze(resolvedAcr)
    this.amr = Object.freeze(resolvedAmr)
    Object.freeze(this)
  }

  static from(input) {
    if (input instanceof VerificationLevel) return input
    if (isPlainObject(input)) return new VerificationLevel(input)
    throw new TypeError('Geçersiz doğrulama düzeyi')
  }

  satisfies(claims, nowSeconds = Date.now() / 1000) {
    if (!claims || typeof claims !== 'object' || !Number.isFinite(nowSeconds)) return false
    if (this.maxAge !== undefined) {
      const authTime = claims.auth_time
      if (!Number.isFinite(authTime) || authTime < 0 || authTime > nowSeconds + 1 || (nowSeconds - authTime) > this.maxAge) {
        return false
      }
    }
    if (this.acr.length > 0) {
      const actual = typeof claims.acr === 'string' ? claims.acr.trim() : ''
      if (!actual) return false
      const numericActual = /^\d+$/.test(actual) ? Number(actual) : null
      const matched = this.acr.some(required =>
        actual === required ||
        (numericActual !== null && /^\d+$/.test(required) && numericActual >= Number(required)),
      )
      if (!matched) return false
    }
    if (this.amr.length > 0) {
      const methods = Array.isArray(claims.amr) ? claims.amr : []
      if (!this.amr.every(required => methods.includes(required))) return false
    }
    return true
  }

  loginOptions(baseOptions = {}) {
    const options = {...baseOptions, prompt: 'login'}
    if (this.maxAge !== undefined) options.maxAge = this.maxAge
    if (this.acr.length > 0) {
      options.acr = {values: [...this.acr], essential: true}
      options.acrValues = this.acr.join(' ')
    }
    return options
  }
}

// Catalog mapping sensitive operations to their required VerificationLevel.
export class VerificationPolicy {
  #levels = new Map()
  #names

  constructor(definitions) {
    if (!isPlainObject(definitions)) throw new TypeError('Geçersiz doğrulama politikası')
    const entries = Object.entries(definitions)
    if (entries.length === 0) throw new TypeError('Doğrulama politikası boş olamaz')
    for (const [rawName, definition] of entries) {
      const name = rawName.trim()
      if (!OPERATION_NAME.test(name)) throw new TypeError('Geçersiz işlem adı')
      this.#levels.set(name, VerificationLevel.from(definition))
    }
    this.#names = Object.freeze([...this.#levels.keys()])
    Object.freeze(this)
  }

  static DEFAULT = new VerificationPolicy({
    'remove-device': new VerificationLevel({maxAge: 300, acr: '1'}),
    'unlink-account': new VerificationLevel({maxAge: 300, acr: '1'}),
    'revoke-consent': new VerificationLevel({maxAge: 300, acr: '1'}),
  })

  has(operation) {
    return typeof operation === 'string' && this.#levels.has(operation.trim())
  }

  levelFor(operation) {
    if (typeof operation !== 'string' || !OPERATION_NAME.test(operation.trim())) {
      throw new TypeError('Geçersiz işlem adı')
    }
    const level = this.#levels.get(operation.trim())
    if (!level) throw new RangeError('İşlem doğrulama düzeyi tanımlı değil')
    return level
  }

  operations() {
    return this.#names
  }
}

// Client-side policy for organization mandatory re-authentication age (OIDC max_age) and second-factor requirement.
// Keeps organization sign-in policy decoupled from the Keycloak adapter and visual theme state.
export class OrganizationPolicy {
  static MAX_AGE_LIMIT = MAX_AUTH_AGE_SECONDS

  #defaultMaxAge
  #rules = new Map()
  #names

  constructor(config = {}) {
    if (hasCredentialField(config)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (hasThemeField(config)) throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
    if (!isPlainObject(config)) throw new TypeError('Geçersiz kurum politikası')

    let defaultMaxAge
    let rawOrganizations = config
    const keys = Object.keys(config)
    const isStructuredMaxAge = Object.hasOwn(config, 'maxAge') && !isPlainObject(config.maxAge)
    const isStructuredOrgs = !isStructuredMaxAge &&
      Object.hasOwn(config, 'organizations') &&
      keys.every(key => key === 'organizations' || key === 'maxAge') &&
      (!isPlainObject(config.organizations) ||
        Object.keys(config.organizations).length === 0 ||
        Object.values(config.organizations).every(entry => isPlainObject(entry)))

    if (isStructuredMaxAge || isStructuredOrgs) {
      if (keys.some(key => key !== 'maxAge' && key !== 'organizations')) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (config.maxAge !== undefined) {
        defaultMaxAge = validateMaxAgeSeconds(config.maxAge, 'Geçersiz kurum politikası')
      }
      rawOrganizations = config.organizations === undefined ? {} : config.organizations
      if (hasCredentialField(rawOrganizations)) throw new TypeError('Doğrudan parola girişi kapalı')
      if (hasThemeField(rawOrganizations)) throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
      if (!isPlainObject(rawOrganizations)) throw new TypeError('Geçersiz kurum politikası')
    }

    for (const [rawId, rule] of Object.entries(rawOrganizations)) {
      if (hasCredentialField(rule)) throw new TypeError('Doğrudan parola girişi kapalı')
      if (hasThemeField(rule)) throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
      const id = rawId.trim()
      if (!id || id === 'default' || !ORGANIZATION_ID.test(id) || !isPlainObject(rule)) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (Object.keys(rule).some(key => key !== 'maxAge' && key !== 'secondFactor')) {
        throw new TypeError('Geçersiz kurum politikası')
      }
      if (Object.hasOwn(rule, 'secondFactor') && typeof rule.secondFactor !== 'boolean') {
        throw new TypeError('Geçersiz kurum politikası')
      }
      let ruleMaxAge
      if (Object.hasOwn(rule, 'maxAge') && rule.maxAge !== undefined) {
        ruleMaxAge = validateMaxAgeSeconds(rule.maxAge, 'Geçersiz kurum politikası')
      }
      this.#rules.set(id, Object.freeze({
        maxAge: ruleMaxAge,
        secondFactor: rule.secondFactor === true,
      }))
    }

    this.#defaultMaxAge = defaultMaxAge
    this.#names = Object.freeze([...this.#rules.keys()])
    Object.freeze(this)
  }

  static EMPTY = new OrganizationPolicy({})

  static from(input = {}, {maxAge} = {}) {
    if (hasCredentialField(input) || hasCredentialField(arguments[1])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (hasThemeField(input) || hasThemeField(arguments[1])) {
      throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
    }
    const resolvedDefault = maxAge === undefined
      ? undefined
      : validateMaxAgeSeconds(maxAge, 'Geçersiz kurum politikası')

    const base = input instanceof OrganizationPolicy ? input : new OrganizationPolicy(input)
    if (resolvedDefault === undefined) return base
    const combinedDefault = base.#defaultMaxAge === undefined
      ? resolvedDefault
      : Math.min(base.#defaultMaxAge, resolvedDefault)
    if (combinedDefault === base.#defaultMaxAge) return base

    const organizations = {}
    for (const [id, rule] of base.#rules.entries()) {
      organizations[id] = {
        secondFactor: rule.secondFactor,
        ...(rule.maxAge !== undefined ? {maxAge: rule.maxAge} : {}),
      }
    }
    return new OrganizationPolicy({maxAge: combinedDefault, organizations})
  }

  get defaultMaxAge() { return this.#defaultMaxAge }

  organizations() { return this.#names }

  has(organization) {
    return typeof organization === 'string' && this.#rules.has(organization.trim())
  }

  ruleFor(organization) {
    if (hasCredentialField(organization)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (typeof organization !== 'string') return null
    return this.#rules.get(organization.trim()) ?? null
  }

  secondFactorFor(organization) {
    return this.ruleFor(organization)?.secondFactor === true
  }

  maxAgeFor(organization) {
    if (hasCredentialField(organization)) throw new TypeError('Doğrudan parola girişi kapalı')
    if (organization === undefined || organization === null) return this.#defaultMaxAge
    const key = parseOrganizationKey(organization)
    const orgMaxAge = this.#rules.get(key)?.maxAge
    if (orgMaxAge !== undefined && this.#defaultMaxAge !== undefined) {
      return Math.min(orgMaxAge, this.#defaultMaxAge)
    }
    return orgMaxAge ?? this.#defaultMaxAge
  }

  maxAgeForOrganizations(candidates) {
    const list = []
    for (const item of candidates ?? []) {
      if (typeof item === 'string') {
        const trimmed = item.trim()
        if (trimmed && trimmed !== 'default' && ORGANIZATION_ID.test(trimmed)) list.push(trimmed)
      }
    }
    if (list.length === 0) return this.#defaultMaxAge
    const ages = list.map(id => this.maxAgeFor(id))
    if (ages.every(age => age !== undefined)) return Math.min(...ages)
    return this.#defaultMaxAge
  }

  levelFor(organization) {
    const maxAge = this.maxAgeFor(organization)
    return maxAge === undefined ? null : new VerificationLevel({maxAge})
  }

  isFresh(claims, {organization, nowSeconds = Date.now() / 1000} = {}) {
    if (hasCredentialField(claims) || hasCredentialField(arguments[1])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    let maxAge = this.#defaultMaxAge
    if (organization !== undefined && organization !== null) {
      if (typeof organization !== 'string') return false
      const trimmed = organization.trim()
      if (!trimmed || trimmed === 'default' || !ORGANIZATION_ID.test(trimmed)) return false
      maxAge = this.maxAgeFor(trimmed)
    }
    if (maxAge === undefined) return true
    if (!claims || typeof claims !== 'object' || !Number.isFinite(nowSeconds)) return false
    const authTime = claims.auth_time
    return Number.isFinite(authTime) && authTime >= 0 && authTime <= nowSeconds + 1 && (nowSeconds - authTime) <= maxAge
  }

  loginOptions(baseOptions = {}, {organization, forceLogin = false} = {}) {
    if (hasCredentialField(baseOptions) || hasCredentialField(arguments[1])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const maxAge = this.maxAgeFor(organization)
    const options = {...baseOptions}
    if (forceLogin) options.prompt = 'login'
    if (maxAge !== undefined) options.maxAge = maxAge
    return options
  }

  toSecondFactorMap() {
    const map = {}
    for (const [id, rule] of this.#rules.entries()) {
      map[id] = {
        secondFactor: rule.secondFactor,
        ...(rule.maxAge !== undefined ? {maxAge: rule.maxAge} : {}),
      }
    }
    return map
  }
}

// Raises the verification level of a sensitive operation when Keycloak marks the session as high risk.
// The risk comes only from the verified token claim (default "idp_risk"). Keycloak copies it from an
// admin-only user attribute. The client cannot lower it: callers pass no risk, and an unreadable,
// unknown or conflicting value counts as high risk.
export class RiskPolicy {
  static #LOW = new Set(['low'])
  static #CLAIM = /^[a-z][a-z0-9_]{0,63}$/
  #claim
  #high

  constructor({claim = 'idp_risk', high = {maxAge: 60}} = {}) {
    if (hasCredentialField(arguments[0])) throw new TypeError('Doğrudan parola girişi kapalı')
    if (typeof claim !== 'string' || !RiskPolicy.#CLAIM.test(claim)) throw new TypeError('Geçersiz risk alanı')
    const level = VerificationLevel.from(high)
    // Keycloak gets only prompt, max_age and acr from the client. An amr rule could never be requested,
    // so a high risk user could never finish. Ask for the method through an acr level instead.
    if (level.amr.length > 0) throw new TypeError('Risk düzeyi amr yerine acr kullanmalı')
    this.#claim = claim
    this.#high = level
    Object.freeze(this)
  }

  static DEFAULT = new RiskPolicy()

  get claim() { return this.#claim }
  get high() { return this.#high }

  // 'high' or 'low'. A token without the claim is low risk. Anything else unreadable is high risk.
  riskOf(access, id) {
    const read = token => (token && typeof token === 'object' && Object.hasOwn(token, this.#claim) ? token[this.#claim] : undefined)
    const values = [read(access), read(id)].filter(value => value !== undefined)
    if (values.length === 0) return 'low'
    return values.every(value => typeof value === 'string' && RiskPolicy.#LOW.has(value.trim().toLowerCase()))
      ? 'low'
      : 'high'
  }

  // The base level of the operation, made at least as strict as the high risk level when needed.
  levelFor(base, risk) {
    const level = VerificationLevel.from(base)
    if (risk === 'low') return level
    const high = this.#high
    const ages = [level.maxAge, high.maxAge].filter(age => age !== undefined)
    const numeric = list => list.length > 0 && list.every(value => /^\d+$/.test(value))
    const same = level.acr.length === high.acr.length && level.acr.every(value => high.acr.includes(value))
    let acr
    if (level.acr.length === 0 || same) acr = high.acr.length > 0 ? high.acr : level.acr
    else if (high.acr.length === 0) acr = level.acr
    else if (numeric(level.acr) && numeric(high.acr)) {
      acr = [String(Math.max(Math.min(...level.acr.map(Number)), Math.min(...high.acr.map(Number))))]
    } else {
      // Named levels have no order. Refuse rather than drop the operation's own level.
      throw Object.assign(new Error('Risk düzeyi işlem düzeyiyle birleştirilemez'), {code: 'INSUFFICIENT_VERIFICATION'})
    }
    return new VerificationLevel({
      ...(ages.length > 0 ? {maxAge: Math.min(...ages)} : {}),
      ...(acr.length > 0 ? {acr: [...acr]} : {}),
      ...(level.amr.length > 0 ? {amr: [...level.amr]} : {}),
    })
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

// Languages the login page offers. Arabic is written right to left.
const LOCALES = /^(tr|en|ar)(-[a-z]{2})?$/i
const RTL = new Set(['ar'])


// Counts outgoing account messages per action type in this browser. Only timestamps are kept,
// never an address, link or token. Over the limit the caller keeps its neutral reply.
export class MessageLimit {
  static DEFAULT = Object.freeze({max: 3, windowSeconds: 900})
  static PREFIX = 'idpass.messages.'
  #max
  #window
  #storage
  #now
  #memory = new Map()

  constructor({max = MessageLimit.DEFAULT.max, windowSeconds = MessageLimit.DEFAULT.windowSeconds} = {}, {storage, now} = {}) {
    if (!Number.isInteger(max) || max < 1 || !Number.isFinite(windowSeconds) || windowSeconds <= 0) {
      throw new TypeError('Geçersiz ileti sınırı')
    }
    this.#max = max
    this.#window = windowSeconds * 1000
    this.#storage = storage
    this.#now = typeof now === 'function' ? now : () => Date.now()
  }

  #read(key) {
    let raw = null
    try { raw = this.#storage?.getItem(key) ?? null } catch {}
    let list = this.#memory.get(key) ?? []
    if (raw !== null) {
      try {
        const parsed = JSON.parse(raw)
        if (Array.isArray(parsed)) list = [...list, ...parsed.filter(Number.isFinite)]
      } catch {}
    }
    return list
  }

  // Returns true and records one message when the action is still under its limit.
  take(action) {
    if (typeof action !== 'string' || !/^[A-Za-z][A-Za-z0-9]*$/.test(action)) throw new TypeError('Geçersiz işlem türü')
    const key = MessageLimit.PREFIX + action
    const now = this.#now()
    const recent = [...new Set(this.#read(key))].filter(time => time > now - this.#window && time <= now).sort((a, b) => a - b)
    if (recent.length >= this.#max) return false
    recent.push(now)
    this.#memory.set(key, recent)
    try { this.#storage?.setItem(key, JSON.stringify(recent)) } catch {}
    return true
  }
}

// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.
export {AccountClosureNotifier, KeycloakClosedAccountSessions, LogoutReceiver} from './logout.mjs'
// Server side: verifies identity responses with the provider's current signing keys.
export {IdentityTokenVerifier} from './keys.mjs'
export {OrganizationClosures, KeycloakClosureDirectory} from './closures.mjs'

// Maps provider failures to known view states. The provider's raw text never leaves this module.
const GUEST_ERRORS = new Set(['login_required', 'interaction_required', 'consent_required', 'account_selection_required'])

function isCancelled(error) {
  return (error?.error === 'access_denied' && !(error instanceof Error)) ||
    (error instanceof Error && error.message === 'User closed the login window.')
}

// keycloak-js 26 throws {error, error_description} when the login page returns with an OAuth error.
function callbackStatus(error) {
  if (!error || typeof error !== 'object' || error instanceof Error || typeof error.error !== 'string') return undefined
  if (isCancelled(error)) return 'cancelled'
  return GUEST_ERRORS.has(error.error) ? 'guest' : 'error'
}

const ALLOWED_PROFILE_FIELDS = Object.freeze(['firstName', 'lastName', 'displayName', 'email'])
const EDITABLE_PROFILE_FIELDS = Object.freeze(['firstName', 'lastName', 'displayName'])
const EDITABLE_PROFILE_SET = new Set(EDITABLE_PROFILE_FIELDS)
const PROFILE_FIELD_SPECS = Object.freeze({
  firstName: Object.freeze({editable: true, required: true, maxLength: 255}),
  lastName: Object.freeze({editable: true, required: true, maxLength: 255}),
  displayName: Object.freeze({editable: true, required: true, maxLength: 511}),
  email: Object.freeze({editable: false, required: true, maxLength: 255}),
})
const PROHIBITED_PERSON_NAME = /[<>/\\";#$%&()*+,:=?@[\]^`{|}~\u0000-\u001f\u007f-\u009f]/
const JWT_LIKE = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/

function normalizeNamePart(value) {
  if (typeof value !== 'string' || PROHIBITED_PERSON_NAME.test(value)) {
    throw new Error('Geçersiz profil adı')
  }
  const normalized = value.trim().replace(/\s+/g, ' ')
  if (!normalized || normalized.length > 255 || JWT_LIKE.test(normalized)) {
    throw new Error('Geçersiz profil adı')
  }
  return normalized
}

function validateUpdateShape(changes) {
  if (!changes || typeof changes !== 'object' || Array.isArray(changes)) {
    throw new Error('Geçersiz profil adı')
  }
  const proto = Object.getPrototypeOf(changes)
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('Geçersiz profil adı')
  }
  for (const key of Reflect.ownKeys(changes)) {
    if (typeof key !== 'string' || !EDITABLE_PROFILE_SET.has(key)) {
      throw new Error('İzinsiz hesap alanı')
    }
  }
  const hasFirst = Object.hasOwn(changes, 'firstName') && changes.firstName !== undefined
  const hasLast = Object.hasOwn(changes, 'lastName') && changes.lastName !== undefined
  const hasDisplay = Object.hasOwn(changes, 'displayName') && changes.displayName !== undefined
  if (!hasFirst && !hasLast && !hasDisplay) {
    throw new Error('Geçersiz profil adı')
  }
  return {hasFirst, hasLast, hasDisplay}
}

function resolveUpdatedNames(changes, {hasFirst, hasLast, hasDisplay}, current) {
  let fullDisplay = null
  if (hasDisplay) {
    if (typeof changes.displayName !== 'string' || PROHIBITED_PERSON_NAME.test(changes.displayName)) {
      throw new Error('Geçersiz profil adı')
    }
    fullDisplay = changes.displayName.trim().replace(/\s+/g, ' ')
    if (!fullDisplay || !fullDisplay.includes(' ')) {
      throw new Error('Geçersiz profil adı')
    }
  }
  if (fullDisplay !== null) {
    let firstName, lastName
    if (hasFirst && hasLast) {
      firstName = normalizeNamePart(changes.firstName)
      lastName = normalizeNamePart(changes.lastName)
    } else if (hasFirst) {
      firstName = normalizeNamePart(changes.firstName)
      if (!fullDisplay.startsWith(firstName + ' ')) throw new Error('Geçersiz profil adı')
      lastName = normalizeNamePart(fullDisplay.slice(firstName.length + 1))
    } else if (hasLast) {
      lastName = normalizeNamePart(changes.lastName)
      if (!fullDisplay.endsWith(' ' + lastName)) throw new Error('Geçersiz profil adı')
      firstName = normalizeNamePart(fullDisplay.slice(0, fullDisplay.length - lastName.length - 1))
    } else {
      const splitAt = fullDisplay.lastIndexOf(' ')
      firstName = normalizeNamePart(fullDisplay.slice(0, splitAt))
      lastName = normalizeNamePart(fullDisplay.slice(splitAt + 1))
    }
    if (`${firstName} ${lastName}` !== fullDisplay) {
      throw new Error('Geçersiz profil adı')
    }
    return {firstName, lastName}
  }
  return {
    firstName: hasFirst ? normalizeNamePart(changes.firstName) : normalizeNamePart(current.firstName),
    lastName: hasLast ? normalizeNamePart(changes.lastName) : normalizeNamePart(current.lastName),
  }
}

function projectAllowedProfile(account) {
  const firstName = normalizeNamePart(account?.firstName)
  const lastName = normalizeNamePart(account?.lastName)
  const email = typeof account?.email === 'string' && !/[\u0000-\u001f\u007f]/.test(account.email)
    ? account.email.trim()
    : ''
  if (!email || email.length > 255 || JWT_LIKE.test(email)) {
    throw new Error('Profil bilgileri alınamadı')
  }
  return Object.freeze({
    firstName,
    lastName,
    displayName: `${firstName} ${lastName}`,
    email,
  })
}

// Live owner of each adapter. Two live applications must never share one adapter's session.
const owners = new WeakMap()
const timedOutClients = new WeakSet()
// keycloak-js mutates the adapter before updateToken settles. Never reuse it mid-check.
const reconnectingClients = new WeakSet()
const HOOKS = ['onAuthError', 'onAuthLogout', 'onAuthRefreshError', 'onTokenExpired', 'onActionUpdate']
const ATTACH = Symbol('idpass.extension.attach')
const CLEAR = Symbol('idpass.extension.clear')
const RUN_FLOW = Symbol('idpass.extension.flow')
const START_EXT = Symbol('idpass.extension.start')
const REOPEN_PAGE = Symbol('idpass.page.reopen')
const IS_STALE_AUTH = Symbol('idpass.stale.auth')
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
export class AuthState {
  static IDLE = Object.freeze({status: 'idle', authenticated: false})
  static GUEST = Object.freeze({status: 'guest', authenticated: false})
  static LOGIN = Object.freeze({status: 'login', authenticated: false})
  static REGISTER = Object.freeze({status: 'register', authenticated: false})
  static RESET_PASSWORD = Object.freeze({status: 'resetPassword', authenticated: false})
  static LOGOUT = Object.freeze({status: 'logout', authenticated: false})
  static AUTHENTICATED = Object.freeze({status: 'authenticated', authenticated: true})
  static UNVERIFIED = Object.freeze({status: 'unverified', authenticated: false})
  static REJECTED = Object.freeze({status: 'rejected', authenticated: false})
  static EXPIRED = Object.freeze({status: 'expired', authenticated: false})
  static ERROR = Object.freeze({status: 'error', authenticated: false})
  static CLOSED = Object.freeze({status: 'closed', authenticated: false})

  static #states = new Map([
    AuthState.IDLE,
    AuthState.GUEST,
    AuthState.LOGIN,
    AuthState.REGISTER,
    AuthState.RESET_PASSWORD,
    AuthState.LOGOUT,
    AuthState.AUTHENTICATED,
    AuthState.UNVERIFIED,
    AuthState.REJECTED,
    AuthState.EXPIRED,
    AuthState.ERROR,
    AuthState.CLOSED,
  ].map(state => [state.status, state]))

  constructor(status) {
    return AuthState.of(status)
  }

  static of(status) {
    const state = AuthState.#states.get(status)
    if (!state) throw new RangeError('Geçersiz giriş durumu')
    return state
  }

  static values() {
    return Object.freeze([...AuthState.#states.values()])
  }

  static changed(previous, next) {
    return previous?.status !== next?.status || previous?.authenticated !== next?.authenticated
  }
}
Object.freeze(AuthState)

export class Idpass {
  static get State() { return AuthState }
  static #AUTHENTICATED_ACTIONS = Object.freeze(['authorize', 'refresh', 'logout'])
  static #UNAVAILABLE_ACTIONS = Object.freeze(['authorize', 'refresh', 'login', 'logout'])
  static #UNVERIFIED_ACTIONS = Object.freeze(['login', 'logout'])
  static #PENDING_ACTIONS = Object.freeze(['logout'])
  static #NO_ACTIONS = Object.freeze([])

  #client
  #listeners = new Set()
  #state = AuthState.IDLE
  #init
  #pending
  #closed = false
  #returnTo
  #logoutTargets
  #registrationAllowed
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
  #sessionId = null
  #logoutSession = null
  #detachReceiver
  #lastIdentity = null
  #userProfile
  #profile
  #directory
  #session = 0
  #sharedSession
  #silentCheck
  #providers
  #organizations
  #enterprises
  #expectedProvider
  #messageLimit
  #actionStatus = null
  #passkey = Object.freeze({status: 'idle'})

  #users
  #tabs
  #channel = null
  // Organization of the last verified sign-in. Tab events carry it, and only the same organization acts on them.
  #eventScope = null
  #passwordChange = null

  #brokeredProvider
  #screens
  #route
  #verificationCooldown
  #verificationUntil = 0
  #account
  #remote
  #action = null
  #fetch
  #storage
  #passkeyResult = null
  #sessions
  #clock
  #waitTimer
  // Time limit of the running sign-in. close() clears it and ends the wait.
  #desktop
  #emailLink
  #loginLimit
  #callbackFailed = false
  #page
  #onVisible
  #cancelled = false
  #secondFactor
  #groupRoles
  #roles = null
  #app
  #appState
  #extension
  #disclosure
  #email = null
  #shared = null
  #location
  #history
  #verificationPolicy
  #riskPolicy
  #lastRisk = 'low'
  #now
  #hooks
  #messages
  #errorCode
  #errorLog
  #sessionLog
  #loggedIn = false
  #identityProviders
  #outages
  #timings
  #refreshRate
  #loginTimeout
  #measuredLogin
  // Per-application sign-in counter. A shared LoginLimit keeps one count for each client.
  #loginQuota
  #loginStartKey() { return 'idpass:login-started:' + this.#providerKey() }

  #servers
  #restoreServer
  #network
  #onNetwork
  #offline
  #reconnectTimer
  #sessionStore
  #onSessionStore
  #unknownSession = null
  #outageVersion = 0
  #refreshingDepth = 0
  #refreshHookFired = false
  #loginHelp
  #organization
  #organizationPolicy
  #expectedOrganization
  #lastOrganization = null
  #lastProvider = null
  #staleAuth = false

  constructor(client, {returnTo, emailLink = false, errorLog, sessionLog, desktop, extension, logoutReceiver, network, sessionStore, timings, refreshRate, loginTimeout, servers, screens = [], route, sharedSession = false, silentCheckUri, logoutTargets = [], registration = true, resetPassword = true, locale, navigate, document: page, tabs, fetch, storage, recoveryLimit, loginLimit, loginHelp, organization, maxAge, clock, verificationCooldown = 60, identityProviders, outages, providers = [], organizations = {}, enterprises = {}, profile, location, history, scopes, theme, tokens, app, adminRole = 'idpass-admin', organizationPolicies = {}, groupRoles, directory, verificationPolicy = VerificationPolicy.DEFAULT, riskPolicy = RiskPolicy.DEFAULT, now}) {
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
    if (desktop !== undefined && (app !== undefined || extension !== undefined || !desktop || typeof desktop.run !== 'function' || typeof desktop.cancel !== 'function')) {
      throw new TypeError('Geçersiz masaüstü girişi')
    }
    if (typeof emailLink !== 'boolean' || (emailLink && (desktop || app || extension))) {
      throw new TypeError('E-posta bağlantısı yalnız web uygulamalarında kullanılabilir')
    }
    this.#emailLink = emailLink
    this.#desktop = desktop
    if (logoutReceiver !== undefined && typeof logoutReceiver?.attach !== 'function') {
      throw new TypeError('Geçersiz çıkış alıcısı')
    }
    // Keycloak identity provider aliases this app accepts, for example ['microsoft'].
    if (!Array.isArray(providers) || providers.some(alias => typeof alias !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/i.test(alias))) {
      throw new TypeError('Geçersiz sağlayıcı')
    }
    this.#providers = new Set(providers)
    // Enterprise (SAML) sign-in: each organization has its own provider, for example {'kurum-a': 'kurum-a-saml'}.
    this.#enterprises = enterprises instanceof EnterpriseRegistry ? enterprises : new EnterpriseRegistry(enterprises)
    for (const alias of this.#enterprises.aliases) {
      if (Object.hasOwn(organizations ?? {}, alias)) throw new TypeError('Geçersiz kuruluş')
      this.#providers.add(alias)
    }
    // Allowed organizations per provider, for example {microsoft: ['<Entra tenant id>']}.
    if (!organizations || typeof organizations !== 'object' || Array.isArray(organizations) ||
        Object.entries(organizations).some(([alias, list]) => !this.#providers.has(alias) ||
          !Array.isArray(list) || list.length === 0 ||
          list.some(id => typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)))) {
      throw new TypeError('Geçersiz kuruluş')
    }
    this.#organizations = new Map(Object.entries(organizations).map(([alias, list]) => [alias, new Set(list)]))
    if (tabs !== undefined && tabs !== false && typeof tabs !== 'function') {
      throw new TypeError('Geçersiz sekme kanalı')
    }
    // Browsers share sign-out across tabs by default. Other runtimes opt in.
    this.#tabs = tabs ?? (typeof Window === 'function' && globalThis instanceof Window &&
      typeof globalThis.BroadcastChannel === 'function' ? name => new globalThis.BroadcastChannel(name) : false)
    // Keep equal to emailResendCooldownSeconds in keycloak.json. Keycloak enforces it on the server too.
    if (!Number.isInteger(verificationCooldown) || verificationCooldown < 1) {
      throw new TypeError('Geçersiz bekleme süresi')
    }
    this.#verificationCooldown = verificationCooldown
    if (typeof registration !== 'boolean') throw new TypeError('Geçersiz kayıt ayarı')
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    const resolvedNow = now ?? clock?.now ?? (() => Date.now())
    if (typeof resolvedNow !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    // Per-organization sign-in rule, for example {'<idp_tenant>': {secondFactor: true, maxAge: 900}}.
    this.#organizationPolicy = OrganizationPolicy.from(organizationPolicies, {maxAge})
    this.#secondFactor = new SecondFactorPolicy({adminRole, organizations: this.#organizationPolicy.toSecondFactorMap()})
    // Approved group-role pairs or live membership filter.
    if (groupRoles === undefined) {
      this.#groupRoles = undefined
    } else if (groupRoles instanceof GroupRoles) {
      this.#groupRoles = groupRoles
    } else if (isPlainObject(groupRoles) && Object.keys(groupRoles).length > 0) {
      this.#groupRoles = new GroupRoles(groupRoles)
    } else {
      throw new TypeError('Geçersiz grup rolü eşlemesi')
    }
    if (directory !== undefined && !(directory instanceof DirectoryAccounts)) {
      throw new TypeError('Geçersiz dizin bağlantısı')
    }
    this.#directory = directory ?? null
    this.#now = resolvedNow
    this.#verificationPolicy = verificationPolicy instanceof VerificationPolicy
      ? verificationPolicy
      : new VerificationPolicy(verificationPolicy)
    if (!(riskPolicy instanceof RiskPolicy)) throw new TypeError('Geçersiz risk politikası')
    this.#riskPolicy = riskPolicy
    parseProfilePermissions(profile)
    if (identityProviders !== undefined && typeof identityProviders !== 'function') {
      throw new TypeError('Geçersiz sağlayıcı kaynağı')
    }
    // Optional ProviderOutages. A provider that keeps failing is paused. The others stay open.
    if (outages !== undefined && !(outages instanceof ProviderOutages)) throw new TypeError('Geçersiz kesinti kaydı')
    this.#outages = outages
    if (timings !== undefined && !(timings instanceof LoginTimings)) throw new TypeError('Geçersiz süre kaydı')
    // Milliseconds Keycloak has to answer a sign-in. A later answer is a timeout, never a success.
    if (loginTimeout !== undefined && !(Number.isFinite(loginTimeout) && loginTimeout > 0)) {
      throw new TypeError('Geçersiz giriş süresi')
    }
    this.#timings = timings
    // Optional RefreshRate. Each Keycloak refresh request is counted as a success or a failure.
    if (refreshRate !== undefined && !(refreshRate instanceof RefreshRate)) throw new TypeError('Geçersiz yenileme kaydı')
    this.#refreshRate = refreshRate
    this.#loginTimeout = loginTimeout
    this.#loginHelp = loginHelp === undefined
      ? LoginHelp.DEFAULT
      : (loginHelp instanceof LoginHelp ? loginHelp : new LoginHelp(loginHelp))
    this.#organization = organization === undefined ? null : parseOrganizationKey(organization)
    this.#disclosure = new Disclosure(scopes)
    if (app !== undefined) this.#app = Idpass.#mobileApp(app, home)
    // A new application on the same adapter, for example after a reopen, replaces the old one.
    if (reconnectingClients.has(client)) throw new Error('Oturum denetimi sürüyor. Sayfayı yenileyin.')
    if (timedOutClients.has(client)) throw new Error('Önceki giriş henüz bitmedi')
    if (extension !== undefined) {
      extension[ATTACH](this)
      this.#extension = extension
    }
    owners.get(client)?.close()
    this.#client = client
    this.#identityProviders = identityProviders
    // Optional ReadyServers. Login, registration and reset then go only to a ready Keycloak node.
    if (servers !== undefined && typeof servers?.pick !== 'function') throw new TypeError('Geçersiz sunucu listesi')
    this.#servers = servers
    this.#returnTo = home
    this.#registrationAllowed = registration
    // Registration is offered only when the app allows it and the provider can start Keycloak's own form.
    const canRegister = this.#app ? typeof client?.createLoginUrl === 'function' : typeof client?.register === 'function'
    this.#registration = registration && canRegister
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
    if (typeof sharedSession !== 'boolean') throw new TypeError('Geçersiz ortak oturum ayarı')
    if (silentCheckUri !== undefined) {
      const silent = new URL(silentCheckUri)
      if (!sharedSession || silent.origin !== new URL(home).origin || silent.username || silent.password || silent.hash || silent.search) {
        throw new TypeError('Geçersiz sessiz denetim adresi')
      }
      this.#silentCheck = silent.href
    }
    this.#sharedSession = sharedSession
    this.#navigate = navigate
    if (!Array.isArray(screens) || (route !== undefined && typeof route !== 'function')) {
      throw new TypeError('Geçersiz ekran listesi')
    }
    this.#screens = new Set(screens.map(screen => {
      const path = this.#inApp(screen)
      if (path === null) throw new TypeError('Geçersiz ekran listesi')
      return path
    }))
    this.#route = route
    this.#users = new KeycloakUsers(client, fetch)
    this.#account = new AccountSessions(client, fetch)
    this.#remote = new RemoteSessions(client, fetch)
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
    if (storage !== undefined && !(storage && ['getItem', 'setItem', 'removeItem'].every(key => typeof storage[key] === 'function'))) {
      throw new TypeError('Geçersiz saklama alanı')
    }
    this.#storage = storage ?? defaultStorage()
    this.#sessions = new KeycloakSessions(client, fetch)
    this.#clock = {
      now: clock?.now ?? (() => Date.now()),
      setTimeout: clock?.setTimeout ?? ((fn, ms) => globalThis.setTimeout(fn, ms)),
      clearTimeout: clock?.clearTimeout ?? (id => globalThis.clearTimeout(id)),
    }
    this.#errorLog = errorLog
    this.#sessionLog = sessionLog
    this.#location = location
    this.#history = history
    if (app !== undefined) this.#app = Idpass.#mobileApp(app, this.#returnTo)
    let store = storage
    if (store === undefined) { try { store = globalThis.localStorage } catch { store = undefined } }
    this.#messageLimit = new MessageLimit(recoveryLimit, {storage: store, now: clock?.now})
    if (loginLimit instanceof LoginLimit) this.#loginQuota = loginLimit
    else if (loginLimit !== undefined) this.#loginQuota = new LoginLimit(loginLimit, {storage: store, now: this.#clock.now})
    if (locale !== undefined) {
    const lang = typeof locale === 'string' && LOCALES.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
    this.#locale = lang
  }
    // keycloak-js reports the application initiated action result after the redirect back.
    this.#hooks = {
      // keycloak-js reports a failed return from the sign-in page here, before init rejects.
      // Examples: the form timed out, or old form data brought back a used code.
      onAuthError: reason => {
        this.#errorCode = errorCode(reason)
        if (reason === undefined || SESSION_CODES.includes(this.#errorCode) || reason?.error_description === 'authentication_expired') {
          this.#callbackFailed = true
        }
      },
      onAuthLogout: () => this.#end('signed-out'),
      onAuthRefreshError: () => {
        if (this.#refreshingDepth > 0) {
          this.#refreshHookFired = true
          return
        }
        this.#end('session-expired')
      },
      onTokenExpired: () => this.#end('token-expired'),
      // keycloak-js reports the application initiated action result after the redirect back.
      onActionUpdate: (status, action) => {
        if (!this.#closed && (action === undefined || action === 'UPDATE_PASSWORD')) {
          this.#passwordChange = ['success', 'cancelled', 'error'].includes(status) ? status : 'error'
        }
        if (this.#closed) return
        if (typeof action !== 'string' || !['success', 'cancelled', 'error'].includes(status)) return
        if (action === PASSKEY_ACTION) this.#passkeyResult = this.#actionStatus = status
        this.#action = Object.freeze({action, status})
      },
    }
    Object.assign(client, this.#hooks)
    owners.set(client, this)
    this.#messages = new ErrorMessages(this.#locale)
    this.#userProfile = new UserProfile(this, new KeycloakAccountGateway(client, {fetch}), {directory: this.#directory})
    this.#profile = profile !== undefined ? new ProfileSummary(this, profile) : null
    // The user may confirm the email in another tab. Coming back only triggers a server read.
    if (typeof page?.addEventListener === 'function') {
      this.#page = page
      this.#onVisible = () => {
        if (page.visibilityState === 'visible') {
          if (this.#state.status === 'unverified') this.checkEmail().catch(() => {})
          else if (this.#state.status === 'unavailable') this.recheckSession().catch(() => {})
        }
      }
      page.addEventListener('visibilitychange', this.#onVisible)
    }
    // Connection loss is its own state. Browsers report it on window with 'offline' and 'online'.
    if (network !== undefined && network !== false && typeof network?.addEventListener !== 'function') {
      throw new TypeError('Geçersiz ağ kaynağı')
    }
    const source = network ?? (typeof Window === 'function' && globalThis instanceof Window ? globalThis : false)
    if (source) {
      this.#network = source
      this.#onNetwork = event => {
        if (event?.type === 'offline') this.#disconnect()
        else if (event?.type === 'online') this.#reconnect().catch(() => {})
      }
      source.addEventListener('offline', this.#onNetwork)
      source.addEventListener('online', this.#onNetwork)
    }
    if (sessionStore !== undefined && sessionStore !== false && typeof sessionStore?.addEventListener !== 'function') {
      throw new TypeError('Geçersiz oturum deposu kaynağı')
    }
    if (sessionStore) {
      this.#sessionStore = sessionStore
      this.#onSessionStore = event => {
        if (event?.type === 'unavailable' || event?.type === 'down') this.#markStoreUnavailable()
        else if ((event?.type === 'ready' || event?.type === 'up') && this.#state.status === 'unavailable') {
          this.recheckSession().catch(() => {})
        }
      }
      for (const type of ['unavailable', 'down', 'ready', 'up']) {
        sessionStore.addEventListener(type, this.#onSessionStore)
      }
    }
    if (logoutReceiver !== undefined) this.#detachReceiver = logoutReceiver.attach(this)
  }

  // Result of the last Keycloak account action, for example {action: 'CONFIGURE_TOTP', status: 'cancelled'}.
  get lastAction() { return this.#action }

  get passwordChange() { return this.#passwordChange }

  get passkey() { return this.#passkey }

  get state() { return this.#state }

  // Result of the last passkey registration: 'success', 'cancelled', 'error' or null.
  get passkeyResult() { return this.#passkeyResult }
  // Only a same-origin absolute path is in-app. "//host", "\\host" and full addresses are not.
  #inApp(path) {
    if (typeof path !== 'string' || !/^\/(?![/\\])/.test(path) || /[\\\u0000-\u001f\u007f]/.test(path)) return null
    const base = new URL(this.#returnTo)
    const url = new URL(path, base)
    if (url.origin !== base.origin || url.username || url.password) return null
    return url.pathname
  }

  #startPath() { return new URL(this.#returnTo).pathname }

  #returnKey() { return 'idpass:return:' + this.#providerKey() }

  // The screen the user asked for travels with this login, never in the redirect address.
  #remember(path) {
    const storage = this.#storage
    if (!storage) return
    try {
      if (path === undefined) { storage.removeItem(this.#returnKey()); return }
      const screen = this.#inApp(path)
      const target = screen !== null && this.#screens.has(screen) ? screen : this.#startPath()
      const transaction = globalThis.crypto?.randomUUID?.() ?? String(Math.random()).slice(2)
      storage.setItem(this.#returnKey(), JSON.stringify({transaction, target, expires: Date.now() + RETURN_TTL}))
    } catch {}
  }

  // Single use: the record is removed on the first return, whatever the outcome.
  #resume() {
    const storage = this.#storage
    if (!storage) return
    let record
    try {
      record = JSON.parse(storage.getItem(this.#returnKey()) ?? 'null')
      storage.removeItem(this.#returnKey())
    } catch { return }
    if (!record || typeof record !== 'object' || typeof record.transaction !== 'string' || !record.transaction) return
    if (!this.#state.authenticated || this.#closed) return
    const screen = Number.isFinite(record.expires) && record.expires > Date.now() ? this.#inApp(record.target) : null
    const target = screen !== null && this.#screens.has(screen) ? screen : this.#startPath()
    this.#open(target)
  }

  #open(path) {
    if (this.#route) { this.#route(path); return }
    const location = this.#location ?? globalThis.location
    if (typeof location?.replace !== 'function') return
    const url = new URL(path, this.#returnTo)
    if (location.href !== url.href) location.replace(url.href)
  }

  // Text for the current failure in the user's language, or null when nothing failed.
  get notice() {
    if (this.#state.status === 'expired') return this.#messages.describe('session_expired')
    if (this.#state.status === 'unavailable') return this.#messages.describe('temporarily_unavailable')
    if (this.#state.status === 'offline') return this.#messages.describe('offline')
    if (this.#state.status === 'cancelled') return this.#messages.describe('access_denied')
    if (this.#state.status === 'error') return this.#messages.describe(this.#errorCode)
    return null
  }

  // Available headless actions depend strictly on authentication state and enabled capabilities, never on visual theme.
  get actions() {
    switch (this.#state.status) {
      case 'idle':
        return this.#idleActions
      case 'guest':
      case 'cancelled':
      case 'rejected':
      case 'error':
        return this.#guestActions
      case 'unverified':
        return Idpass.#UNVERIFIED_ACTIONS
      case 'expired':
        return this.#expiredActions
      case 'unavailable':
        return Idpass.#UNAVAILABLE_ACTIONS
      case 'authenticated':
        return Idpass.#AUTHENTICATED_ACTIONS
      case 'login':
      case 'register':
      case 'resetPassword':
      case 'offline':
      case 'reauthenticate':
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
  async #openMobile(kind, options = this.#entryOptions({kind})) {
    if (typeof this.#client.createLoginUrl !== 'function') throw new Error('Mobil giriş desteklenmiyor')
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

  // Text direction of the client's page. It follows the chosen language.
  get direction() { return RTL.has(this.#locale) ? 'rtl' : 'ltr' }

  // Verification codes keep their digit order in every language.
  get codeDirection() { return 'ltr' }

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return this.#identity }
  // Only client roles from approved pairs. Never a data permission.
  get approvedRoles() { return this.state.authenticated ? this.#roles : null }
  // Permitted account profile snapshot or configured display summary, kept separate from session state and tokens.
  get profile() { return this.#profile ? this.#profile.view : this.#userProfile.data }
  get userProfile() { return this.#userProfile }
  // Corporate directory whose allowed fields Keycloak imports, or null when none is configured.
  get directory() { return this.#directory }
  get allowedProfileFields() { return this.#userProfile.allowedFields }
  get editableProfileFields() { return this.#userProfile.editableFields }

  // What the app asks for, split into required and optional fields with their purpose.
  disclosure() { return this.#disclosure.describe(this.#locale) }

  get organizationPolicy() { return this.#organizationPolicy }

  // Reads the maximum authentication age (in seconds) required by the client policy for the organization.
  maxAge(organization) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (arguments.length > 1 || hasCredentialField(organization)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (organization !== undefined) return this.#organizationPolicy.maxAgeFor(organization)
    return this.#policyMaxAge()
  }

  // Sign-in help selected strictly from verified records, preserving general support.
  loginHelp(context) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (arguments.length > 1) throw new TypeError('Geçersiz yardım bağlamı')
    const verifiedOrg = this.#identity?.organization ?? this.#organization ?? undefined
    if (context === undefined) {
      return this.#loginHelp.resolve({organization: verifiedOrg, locale: this.#locale})
    }
    if (typeof context === 'string') {
      return this.#loginHelp.resolve({organization: context, locale: this.#locale})
    }
    if (!isPlainObject(context)) throw new TypeError('Geçersiz yardım bağlamı')
    const hasOrg = Object.hasOwn(context, 'organization')
    return this.#loginHelp.resolve({
      ...context,
      organization: hasOrg ? context.organization : verifiedOrg,
      locale: context.locale ?? this.#locale,
    })
  }

  // The data the app may use now. An unverified email is never included.
  sharedData() {
    return this.state.authenticated ? this.#shared : null
  }

  // Realm roles this sign-in forwards to the app. Group roles are checked against the membership source.
  // Returns null when nobody is signed in or the person changed while the source answered.
  async roles() {
    if (!this.state.authenticated || !this.#identity) return null
    const identity = this.#identity
    const roles = this.#client.tokenParsed?.realm_access?.roles
    const list = Array.isArray(roles) ? roles.filter(role => typeof role === 'string' && role !== '') : []
    if (this.#groupRoles && !this.#groupRoles.usesMembership) return this.approvedRoles
    const result = this.#groupRoles ? await this.#groupRoles.filter(identity, list) : Object.freeze([...new Set(list)])
    const now = this.#identity
    if (!this.state.authenticated || !now || now.issuer !== identity.issuer || now.subject !== identity.subject) return null
    return result
  }

  #captureDisclosure() {
    const {tokenParsed: access, idTokenParsed: id} = this.#client
    const data = {...access, ...id}
    const source = id?.email !== undefined ? id : access
    const mismatch = id?.email !== undefined && access.email !== undefined && id.email !== access.email
    data.email_verified = !mismatch && source.email_verified === true && access.email_verified !== false
    this.#email = data.email_verified && typeof data.email === 'string' ? data.email : null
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
    const now = this.#now() / 1000
    const fresh = token => token && typeof token === 'object' && token.iss === issuer &&
      typeof token.sub === 'string' && token.sub !== '' && Number.isFinite(token.exp) && token.exp > now
    if (!fresh(access) || access.azp !== client.clientId) return null
    if (access.sid !== undefined && (typeof access.sid !== 'string' || access.sid === '')) return null
    if (id !== undefined) {
      if (!fresh(id)) return null
      if (id.sid !== undefined && (typeof id.sid !== 'string' || id.sid === '')) return null
      if (access.sid !== undefined && id.sid !== undefined && access.sid !== id.sid) return null
      const audience = Array.isArray(id.aud) ? id.aud : [id.aud]
      if (id.sub !== access.sub || !audience.includes(client.clientId) ||
          ((audience.length > 1 || id.azp !== undefined) && id.azp !== client.clientId)) return null
      if (id.identity_provider !== undefined && id.identity_provider !== access.identity_provider) return null
      if (id.idp_tenant !== undefined && id.idp_tenant !== access.idp_tenant) return null
    }
    // Keycloak adds identity_provider after a brokered login. It must name a provider this app lists.
    const provider = access.identity_provider
    if (this.#expectedProvider !== undefined && provider !== this.#expectedProvider) return null
    if (this.#expectedOrganization !== undefined) {
      const tokenTenant = access.idp_tenant
      if (tokenTenant !== undefined && tokenTenant !== this.#expectedOrganization) return null
    }
    // An organization registered for enterprise SAML accepts only its assigned provider.
    for (const org of [access.idp_tenant, this.#expectedOrganization, this.#organization]) {
      const assigned = this.#enterprises.providerFor(org)
      if (assigned !== undefined && (provider !== assigned || access.idp_tenant !== org)) return null
    }
    if (provider === undefined) return Object.freeze({issuer, subject: access.sub})
    if (typeof provider !== 'string' || (!this.#providers.has(provider) && provider !== this.#brokeredProvider)) return null
    // idp_tenant comes from the Keycloak user record. Keycloak copies it from the provider at each login.
    // A registered enterprise provider may only sign in its own organization.
    const fixed = this.#enterprises.organizationOf(provider)
    if (fixed !== undefined) {
      if (access.idp_tenant !== fixed) return null
      return Object.freeze({issuer, subject: access.sub, provider, organization: fixed})
    }
    const allowed = this.#organizations.get(provider)
    if (!allowed) return Object.freeze({issuer, subject: access.sub, provider})
    const organization = access.idp_tenant
    if (typeof organization !== 'string' || !allowed.has(organization)) return null
    if (this.#expectedOrganization !== undefined && organization !== this.#expectedOrganization) return null
    return Object.freeze({issuer, subject: access.sub, provider, organization})
  }

  #tokenOrganization(identity) {
    if (identity?.organization) return identity.organization
    const rawTenant = this.#client.tokenParsed?.idp_tenant ?? this.#client.idTokenParsed?.idp_tenant
    if (typeof rawTenant === 'string') {
      const trimmed = rawTenant.trim()
      if (trimmed && trimmed !== 'default' && ORGANIZATION_ID.test(trimmed)) return trimmed
    }
    return this.#expectedOrganization ?? this.#organization
  }

  #currentOrganization() {
    const verified = this.#identity ?? this.#verified()
    if (verified) return this.#tokenOrganization(verified)
    return this.#expectedOrganization ?? this.#lastOrganization ?? this.#organization
  }

  #policyMaxAge({organization, provider} = {}) {
    if (organization !== undefined) return this.#organizationPolicy.maxAgeFor(organization)
    const activeOrg = this.#currentOrganization()
    if (activeOrg !== null) {
      const orgAge = this.#organizationPolicy.maxAgeFor(activeOrg)
      if (orgAge !== undefined) return orgAge
    }
    const providerKey = provider ?? this.#expectedProvider ?? this.#lastProvider ?? undefined
    if (providerKey !== undefined) {
      const fixed = this.#enterprises.organizationOf(providerKey)
      if (fixed !== undefined) {
        const fixedAge = this.#organizationPolicy.maxAgeFor(fixed)
        if (fixedAge !== undefined) return fixedAge
      }
      const allowed = this.#organizations.get(providerKey)
      if (allowed) {
        const providerAge = this.#organizationPolicy.maxAgeForOrganizations(allowed)
        if (providerAge !== undefined) return providerAge
      }
    }
    if (this.#organizations.size > 0) {
      const allAllowed = new Set([...this.#organizations.values()].flatMap(set => [...set]))
      const inferred = this.#organizationPolicy.maxAgeForOrganizations(allAllowed)
      if (inferred !== undefined) return inferred
    }
    return this.#organizationPolicy.defaultMaxAge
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

  // Login and app permission are separate checks. An admin token, or a token of an organization
  // whose policy asks for a second factor, counts only after Keycloak reports both the password
  // and the authenticator app code (RFC 8176 amr). Linking the app runs as a required action and
  // does not add "otp", so that sign-in is refused and the next one must enter the password and a fresh code.
  #secondFactorMet(access) {
    return this.#secondFactor.met(access)
  }

  #verificationClaims() {
    if (!this.#verified()) return null
    const access = this.#client.tokenParsed
    const id = this.#client.idTokenParsed

    const accessAuthTime = access?.auth_time
    const idAuthTime = id?.auth_time
    let authTime
    if (accessAuthTime !== undefined && idAuthTime !== undefined) {
      authTime = accessAuthTime === idAuthTime && Number.isFinite(accessAuthTime) ? accessAuthTime : undefined
    } else {
      const candidate = idAuthTime !== undefined ? idAuthTime : accessAuthTime
      authTime = Number.isFinite(candidate) ? candidate : undefined
    }

    const accessAcr = access?.acr
    const idAcr = id?.acr
    let acr
    if (accessAcr !== undefined && idAcr !== undefined) {
      acr = accessAcr === idAcr && typeof accessAcr === 'string' ? accessAcr : undefined
    } else {
      const candidate = idAcr !== undefined ? idAcr : accessAcr
      acr = typeof candidate === 'string' ? candidate : undefined
    }

    const accessAmr = Array.isArray(access?.amr) ? access.amr.filter(item => typeof item === 'string') : undefined
    const idAmr = Array.isArray(id?.amr) ? id.amr.filter(item => typeof item === 'string') : undefined
    const amr = accessAmr !== undefined && idAmr !== undefined
      ? accessAmr.filter(item => idAmr.includes(item))
      : (accessAmr ?? idAmr ?? [])

    return Object.freeze({auth_time: authTime, acr, amr: Object.freeze(amr)})
  }

  #settle(fallback) {
    if (this.#closed) return
    this.#logoutSession = null
    const pendingUnknown = this.#unknownSession
    this.#unknownSession = null
    const identity = this.#verified()
    if (pendingUnknown && identity &&
        (identity.issuer !== pendingUnknown.issuer || identity.subject !== pendingUnknown.subject ||
          (pendingUnknown.sessionId !== null && pendingUnknown.sessionId !== this.#client.tokenParsed?.sid))) {
      this.#reauth = true
      this.#identity = null
      this.#sessionId = null
      this.#lastIdentity = null
      this.#dropToken()
      this.#publish('rejected')
      return
    }
    if (identity && !this.#secondFactorMet(this.#client.tokenParsed)) {
      this.#reauth = true
      this.#identity = null
      this.#sessionId = null
      this.#lastIdentity = null
      try { this.#client.clearToken?.() } catch {}
      this.#publish('rejected')
      return
    }
    if (identity && this.#client.tokenParsed.email_verified !== true && !this.#disclosure.emailOptional) {
      this.#lastIdentity = null
      this.#publish('unverified')
      return
    }
    if (identity) {
      const tokenOrg = this.#tokenOrganization(identity)
      const requiredMaxAge = this.#organizationPolicy.maxAgeFor(tokenOrg)
      if (requiredMaxAge !== undefined) {
        const claims = this.#verificationClaims()
        const fresh = claims !== null &&
          this.#organizationPolicy.isFresh(claims, {organization: tokenOrg, nowSeconds: this.#now() / 1000})
        if (!fresh) {
          const activeSignIn = this.#pending?.action === 'login' || this.#pending?.action === 'switchAccount'
          this.#identity = null
          this.#sessionId = null
          this.#shared = null
          this.#roles = null
          verifiedProfiles.delete(this)
          this.#dropToken()
          if (activeSignIn) {
            this.#reauth = true
            this.#staleAuth = false
            this.#lastIdentity = null
            this.#publish('rejected')
          } else {
            this.#staleAuth = true
            this.#lastIdentity = identity
            this.#lastOrganization = tokenOrg
            this.#lastProvider = identity.provider ?? null
            this.#publish('expired', 'session-expired')
          }
          return
        }
      }
      const sid = this.#client.tokenParsed.sid ?? this.#client.idTokenParsed?.sid ??
        (typeof this.#client.sessionId === 'string' && this.#client.sessionId !== '' ? this.#client.sessionId : null)
      if (this.#identity && (this.#identity.issuer !== identity.issuer || this.#identity.subject !== identity.subject ||
          (this.#sessionId !== null && sid !== null && this.#sessionId !== sid))) {
        this.#publish('guest')
      }
      const previous = JSON.stringify([this.#identity, this.#shared, verifiedProfiles.get(this), this.#roles])
      this.#staleAuth = false
      this.#identity = identity
      this.#sessionId = sid ?? null
      this.#lastIdentity = identity
      this.#lastOrganization = tokenOrg
      this.#lastProvider = identity.provider ?? null
      this.#eventScope = identity.organization ?? null
      this.#lastRisk = this.#riskPolicy.riskOf(this.#client.tokenParsed, this.#client.idTokenParsed)
      this.#shared = this.#captureDisclosure()
      this.#roles = this.#groupRoles?.resolve(this.#client.tokenParsed) ?? Object.freeze([])
      verifiedProfiles.set(this, this.#extractProfileClaims())
      const changed = previous !== JSON.stringify([identity, this.#shared, verifiedProfiles.get(this), this.#roles])
      this.#publish('authenticated', undefined, changed)
      return
    }
    const claimed = this.#client.authenticated
    this.#identity = null
    this.#sessionId = null
    if (fallback !== 'expired' || claimed) this.#lastIdentity = null
    this.#shared = null
    this.#roles = null
    verifiedProfiles.delete(this)
    if (claimed) this.#dropToken()
    this.#publish(claimed ? 'rejected' : fallback)
  }

  #dropToken() {
    try { this.#client.clearToken?.() } catch {}
    if (this.#client.authenticated) {
      try { this.#client.authenticated = false } catch {}
    }
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz abone')
    const subscription = {listener}
    this.#listeners.add(subscription)
    listener(this.#state)
    return () => this.#listeners.delete(subscription)
  }

  #publish(status, extra, changed = false) {
    if (this.#closed) return
    if (status !== 'offline' && status !== 'reconnecting') this.#offline = undefined
    if (status !== 'unavailable' && status !== 'offline' && status !== 'reconnecting') this.#unknownSession = null
    if (status !== 'error') this.#errorCode = undefined
    if (status === 'authenticated' || status === 'guest' || status === 'logout') this.#verificationUntil = 0
    if (status !== 'throttled') this.#stopWait()

    if (status !== 'authenticated') {
      this.#identity = null
      this.#sessionId = null
      this.#passkey = Object.freeze({status: 'idle'})
      this.#shared = null
      this.#roles = null
      verifiedProfiles.delete(this)
      this.#session++
      if (status !== 'login' && status !== 'register') {
        if (status === 'logout') this.#desktop?.cancel()
        this.#extension?.[CLEAR]({closed: false, abortActive: status === 'logout'})
      }
    }
    const reason = typeof extra === 'string' ? extra : undefined
    const state = {status, authenticated: status === 'authenticated', ...(reason ? {} : extra)}
    // relogin tells the client that only a new login continues. A token-only expiry can still refresh.
    if (reason) Object.assign(state, {reason, relogin: reason !== 'token-expired'})
    if (status === 'cancelled') state.options = this.#options()
    const canonical = AuthState.values().find(item => item.status === status)
    const next = canonical && Object.keys(state).length === 2 ? canonical : Object.freeze(state)
    if (this.#state === next && !changed) return
    this.#state = next
    if (next.authenticated && !this.#loggedIn) logSuccess(this.#sessionLog, this.#client.tokenParsed)
    this.#loggedIn = next.authenticated
    for (const subscription of [...this.#listeners]) {
      if (this.#state !== next) break
      if (this.#listeners.has(subscription)) subscription.listener(next)
    }
  }

  // The ways in this client offers again after a cancel.
  #options() {
    const options = ['login']
    if (this.#registration) options.push('register')
    if (this.#resetPassword) options.push('resetPassword')
    return Object.freeze(options)
  }

  // A cancel never signs in. Tokens from an older return are dropped.
  // Only a new login or register chosen by the person can continue.
  // Bind the next callback in this tab to the chosen provider. Keycloak validates OAuth state.
  #providerKey() {
    const {authServerUrl, realm, clientId} = this.#client
    return 'idpass:provider:' + JSON.stringify([authServerUrl, realm, clientId, this.#returnTo])
  }

  #rememberProvider(alias) {
    if (!this.#storage) return
    if (!alias) this.#storage.removeItem?.(this.#providerKey())
    else this.#storage.setItem(this.#providerKey(), JSON.stringify({alias, at: Date.now()}))
  }

  #isLoginReturn(href) {
    if (!href) return false
    const url = new URL(href), target = new URL(this.#returnTo)
    if (url.origin !== target.origin || url.pathname !== target.pathname) return false
    return [url.searchParams, new URLSearchParams(url.hash.slice(1))]
      .some(params => Boolean(params.get('state') && params.get('code')))
  }

  async #restoreProvider(href) {
    if (!this.#storage) return
    const saved = this.#storage.getItem(this.#providerKey())
    if (!saved) return
    if (!this.#isLoginReturn(href)) return
    this.#rememberProvider()
    const {alias, at} = JSON.parse(saved)
    if (!Number.isFinite(at) || at > Date.now() || Date.now() - at > 600000 ||
        typeof alias !== 'string' || !alias) throw new Error('Geçersiz giriş dönüşü')
    this.#expectedProvider = alias
    if (!this.#identityProviders && this.#providers.has(alias)) return
    if (!(await this.#availableProvider(alias))) throw new Error('Sağlayıcı kullanılamıyor')
    this.#brokeredProvider = alias
  }

  #cancel() {
    if (this.#closed || owners.get(this.#client) !== this) return
    this.#remember()
    this.#takeLoginStart()
    this.#cancelled = true
    this.#identity = null
    try { this.#client.clearToken?.() } catch {}
    this.#publish('cancelled')
  }

  start() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    let callbackHref
    this.#init ??= Promise.resolve().then(() => {
      if (this.#closed) return false
      if (this.#storage && (this.#screens.size || this.#providers.size || this.#identityProviders)) {
        callbackHref = (this.#location ?? globalThis.location)?.href
      }
      return initOnce(this.#client, this.#initOptions())
    }).then(async () => {
      if (this.#closed) return this.state
      this.#scrubAddress()
      if (callbackHref) {
        try {
          await this.#restoreProvider(callbackHref)
        } catch (error) {
          if (!this.#closed && owners.get(this.#client) === this) this.#dropToken()
          throw error
        }
        if (this.#closed) return this.state
      }
      const started = this.#takeLoginStart()
      const elapsed = started === undefined ? undefined : this.#clock.now() - started
      if (elapsed !== undefined && this.#loginTimeout !== undefined && elapsed >= this.#loginTimeout) {
        this.#timings?.record('timeout', elapsed)
        this.#remember()
        this.#dropToken()
        this.#publish('error')
        return this.state
      }
      this.#listen()
      this.#settle('guest')
      if (this.#outages && this.#expectedProvider && this.state.authenticated && this.#isLoginReturn(callbackHref)) {
        try { this.#outages.record(this.#expectedProvider, true) } catch {}
      }
      if (elapsed !== undefined) this.#timings?.record(this.state.authenticated ? 'success' : 'failure', elapsed)
      await this.#finishPasskey()
      if (this.#isLoginReturn(callbackHref)) this.#resume()
      else if (this.#screens.size) this.#remember()
      return this.state
    }, error => {
      if (this.#closed || owners.get(this.#client) !== this) return
      this.#remember()
      this.#takeLoginStart()
      // The broker answered with an OAuth error. Count it for the provider chosen before the redirect.
      if (this.#outages && callbackStatus(error) === 'error') {
        const alias = this.#savedProviderAlias()
        if (alias) {
          try { this.#outages.record(alias, false) } catch {}
          this.#rememberProvider()
        }
      }
      // Keycloak returned an OAuth error to the redirect address. The adapter is ready for a new login.
      if (this.#callbackFailed && !this.#closed) {
        this.#scrubAddress()
        try { this.#client.clearToken?.() } catch {}
        this.#expire()
        return this.state
      }
      const status = callbackStatus(error)
      if (!status || typeof this.#client.login !== 'function') throw error
      this.#scrubAddress()
      if (status === 'cancelled') this.#cancel()
      else this.#fail(error, status)
    }).then(() => this.state).catch(reason => {
      if (this.#closed || owners.get(this.#client) !== this) return this.state
      this.#scrubAddress()
      if (isCancellation(reason) && !this.#closed) {
        this.#cancel()
        return this.state
      }
      this.#fail(reason)
      throw new Error('Kimlik hizmeti başlatılamadı')
    })
    return this.#init.then(() => this.state)
  }

  // With a shared session, Keycloak checks its own sign-in without showing a page (prompt=none).
  // Another app of the same realm then opens without asking for the password again.
  #initOptions() {
    const options = {flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo}
    if (this.#desktop || this.#emailLink) options.responseMode = 'query'
    if (!this.#sharedSession) return options
    options.onLoad = 'check-sso'
    if (this.#silentCheck) options.silentCheckSsoRedirectUri = this.#silentCheck
    return options
  }

  #stopWait() {
    if (this.#waitTimer === undefined) return
    this.#clock.clearTimeout(this.#waitTimer)
    this.#waitTimer = undefined
  }

  // Shows the wait in an accessible live region. When it ends, sign-in opens again.
  #throttle(seconds) {
    const retryAt = this.#clock.now() + seconds * 1000
    this.#publish('throttled', {retryAfter: seconds, retryAt, announce: 'polite',
      message: RetryWait.text(seconds, this.#locale)})
    this.#waitTimer = this.#clock.setTimeout(() => {
      this.#waitTimer = undefined
      if (this.state.status === 'throttled' && this.state.retryAt === retryAt) this.#publish('guest')
    }, seconds * 1000)
  }

  #waiting() {
    return this.state.status === 'throttled' && this.#clock.now() < this.state.retryAt
  }

  #fail(reason, status = 'error') {
    if (status === 'error') logFailure(this.#errorLog, reason)
    this.#errorCode = errorCode(reason) ?? this.#errorCode
    this.#publish(status)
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

  // Turns a Keycloak session event into local state. Each end reaches subscribers once.
  // Reasons: 'token-expired' (refresh may renew), 'session-expired' (idle limit or failed refresh)
  // and 'signed-out' (Keycloak reported a logout for a live session).
  #expire() { this.#end('session-expired') }

  #end(reason) {
    if (this.#closed) return
    const state = this.#state
    // Keycloak may report an end while the connection is down. It is applied when the connection returns.
    if (state.status === 'offline') {
      if (reason !== 'token-expired' && this.#offline) this.#offline.ended ??= reason
      return
    }
    // A local access-token expiry cannot decide a pending server-side session check.
    if ((state.status === 'unavailable' || state.status === 'reconnecting') && reason === 'token-expired') return
    if (reason === 'signed-out') {
      const live = state.authenticated || state.status === 'unverified' || state.status === 'unavailable' ||
        (state.status === 'expired' && state.reason === 'token-expired')
      if (live) this.#publish('guest', reason)
      return
    }
    if (reason === 'session-expired') this.#reauth = true
    if (state.status === 'expired' && (state.reason === reason || state.reason === 'session-expired')) return
    this.#publish('expired', reason)
  }

  #expectedOutageSession() {
    if (this.#unknownSession) return this.#unknownSession
    if (this.#identity) {
      return {issuer: this.#identity.issuer, subject: this.#identity.subject, sessionId: this.#sessionId}
    }
    if (this.#lastIdentity) {
      return {issuer: this.#lastIdentity.issuer, subject: this.#lastIdentity.subject, sessionId: this.#sessionId}
    }
    return null
  }

  #pauseForOutage(expected) {
    if (this.#closed || !expected?.issuer || !expected?.subject) return
    this.#unknownSession = Object.freeze({
      issuer: expected.issuer,
      subject: expected.subject,
      sessionId: expected.sessionId ?? null,
    })
    if (this.#state.status === 'unavailable') return
    this.#publish('unavailable', {reason: 'temporarily-unavailable', relogin: false})
  }

  #markStoreUnavailable() {
    this.#outageVersion++
    if (this.#closed || this.#signedOut || this.#reauth) return
    if (this.#state.status === 'offline' || this.#state.status === 'reconnecting') return
    const expected = (this.#state.authenticated ||
      (this.#state.status === 'expired' && this.#state.reason === 'token-expired') ||
      this.#state.status === 'unavailable')
      ? this.#expectedOutageSession()
      : null
    if (!expected || !this.#client.authenticated) return
    this.#pauseForOutage(expected)
  }

  #recordRefresh(outcome) {
    // Metrics cannot change a login decision.
    try { this.#refreshRate?.record(outcome, this.#clock.now()) } catch {}
  }

  async #callUpdateToken(minValidity, measure = false) {
    const version = this.#outageVersion
    let attempted = false
    this.#refreshingDepth++
    this.#refreshHookFired = false
    try {
      const result = await this.#onReadyServer(() => {
        attempted = true
        return this.#client.updateToken(minValidity)
      })
      if (version !== this.#outageVersion || (this.#unknownSession && result !== true)) throw new SessionStoreUnavailable()
      if (result && typeof result === 'object' && (result.status === 'unknown' || result.verified === false)) {
        throw new SessionStoreUnavailable()
      }
      if (this.#refreshHookFired && !this.#closed) {
        this.#refreshHookFired = false
        throw new Error('invalid_grant')
      }
      if (measure && result === true) this.#recordRefresh('success')
      return result
    } catch (error) {
      if (measure && attempted) this.#recordRefresh('failure')
      throw error
    } finally {
      this.#refreshingDepth--
      this.#refreshHookFired = false
    }
  }

  #run(action, call, after, initiator) {
    if (action !== 'logout' && reconnectingClients.has(this.#client)) {
      return Promise.reject(new Error('Oturum denetimi sürüyor. Sayfayı yenileyin.'))
    }
    if (timedOutClients.has(this.#client)) return Promise.reject(new Error('Önceki giriş henüz bitmedi'))
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending) {
      const sameVerify = this.#unknownSession !== null &&
        (action === 'authorize' || action === 'refresh') &&
        (this.#pending.action === 'authorize' || this.#pending.action === 'refresh')
      if ((this.#pending.action === action && this.#pending.initiator === initiator) || sameVerify) {
        return this.#pending.promise
      }
      if (action !== 'logout') return Promise.reject(new Error('Başka işlem sürüyor'))
    }
    const promise = this.start().then(async () => {
      if (this.#closed) return this.state
      if (this.#pending?.promise !== promise) throw new Error('Oturum değişti')
      // These actions keep the current sign-in. Only a changed session moves the state.
      const renewal = action === 'refresh' || action === 'authorize' || action === 'addPasskey' || action === 'registerPasskey' ||
        action === 'completePasskeyRemoval' || action === 'completeAuthenticatorChange' || action === 'checkEmail'
      const generation = this.#session
      if (!renewal) {
        if (action !== 'logout') this.#cancelled = false
        this.#publish(action)
      }
      if (this.#closed) return this.state
      try {
        await call()
        if (this.#pending?.promise !== promise) {
          if (this.#signedOut && !this.#closed && owners.get(this.#client) === this) {
            try { this.#client.clearToken?.() } catch {}
          }
          throw new Error('Oturum değişti')
        }
        if (renewal && this.#signedOut) throw new Error('Oturum kapatıldı')
        if (renewal ? generation === this.#session : this.state.status === action) {
          if (action === 'logout' || action === 'logoutAll') this.#publish('guest')
          else {
            try {
              this.#settle('guest')
            } finally {
              if (action === 'login') this.#expectedOrganization = undefined
            }
            if (action === 'login' && this.state.authenticated) this.#signedOut = false
          }
        } else if (action === 'login') {
          this.#expectedOrganization = undefined
        }
        return this.state
      } catch (reason) {
        if (this.#pending?.promise !== promise || this.#closed) throw new Error('Oturum değişti')
        if (action === 'login') this.#expectedOrganization = undefined
        // The session ended while the request ran. A late answer from another node cannot restore it.
        if (renewal && this.#signedOut) {
          this.#dropToken()
          throw new Error('Yeniden giriş gerekli')
        }
        // The waiting screen stays. The user can try again.
        if (action === 'checkEmail') throw new Error('E-posta durumu okunamadı')
        if (action === 'refresh' || action === 'authorize') {
          const expected = this.#expectedOutageSession()
          if (SessionVerification.isTemporaryOutage(reason) &&
              this.#client.authenticated && expected && !this.#signedOut && !this.#reauth) {
            this.#pauseForOutage(expected)
            throw new SessionStoreUnavailable()
          }
          this.#unknownSession = null
          this.#end('session-expired')
          this.#dropToken()
          throw new Error('Yeniden giriş gerekli')
        }
        if (action === 'registerPasskey') throw new Error('Geçiş anahtarı kaydedilemedi')
        if (action === 'addPasskey') throw new Error('Geçiş anahtarı eklenemedi')
        const wait = action === 'login' ? RetryWait.read(reason, this.#clock.now()) : undefined
        if (wait !== undefined) {
          this.#throttle(wait)
          throw new Error('Yeniden denemeden önce bekleyin')
        }
        // Release the lock before publishing so a re-enabled login button can start a new attempt at once.
        this.#pending = undefined
        const cancelled = isCancelled(reason)
        if (cancelled && action === 'login') this.#cancel()
        else this.#fail(reason, cancelled ? 'cancelled' : 'error')
        throw new Error(cancelled ? (action === 'login' ? 'Giriş iptal edildi' : 'İşlem iptal edildi') : 'Kimlik işlemi tamamlanamadı')
      }
    }).then(state => {
      after?.(state)
      return this.state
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

  #entryOptions({kind = 'login', organization, provider} = {}) {
    const options = this.#baseOptions()
    if (kind === 'login') {
      const maxAge = this.#policyMaxAge({organization, provider})
      if (maxAge !== undefined) options.maxAge = maxAge
    }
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
    // Keycloak picks the email language from kc_locale before the stored profile language.
    // ui_locales alone loses to an older profile choice, so the recovery email could arrive in another language.
    if (this.#locale) url.searchParams.set('kc_locale', this.#locale)
    return url.href
  }

  #renew(action, minValidity) {
    if (this.#signedOut || this.#cancelled) return Promise.reject(new Error('Giriş gerekli'))
    // A failed refresh during an outage would end a session Keycloak still holds. Wait for the connection.
    if (['offline', 'reconnecting'].includes(this.#state.status)) return Promise.reject(new Error('Bağlantı bekleniyor'))
    if (this.#reauth || this.#staleAuth) return Promise.reject(new Error('Yeniden giriş gerekli'))
    const requiredValidity = this.#unknownSession !== null ? -1 : minValidity
    return this.#run(action, () => this.#callUpdateToken(requiredValidity, true))
  }

  // Fails before any state change when neither the adapter nor the host can redirect.
  #redirect(method) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if ((this.#app || this.#extension) && ['login', 'register'].includes(method)) return null
    if (typeof this.#client[method] === 'function') return null
    if (method === 'resetPassword' && this.#navigate && typeof this.#client.createLoginUrl === 'function') return null
    return Promise.reject(new RedirectUnavailable())
  }

  async #openExtension(kind, customOptions) {
    const options = {...(customOptions ?? this.#entryOptions({kind})), redirectUri: this.#extension.returnTo}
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
    }, undefined, initiator)
  }

  // Keycloak alone checks the password. This library never takes credentials,
  // so a direct password request gets no session and never reaches the adapter.
  #refuseCredentials(args, {allowOrganization = false} = {}) {
    const [first, ...rest] = args
    const allowedFirst = first === undefined ||
      (isPlainObject(first) && Object.keys(first).every(key =>
        key === 'returnPath' || (allowOrganization && key === 'organization')))
    if (allowedFirst && rest.every(arg => arg === undefined)) return null
    return Promise.reject(new Error('Doğrudan parola girişi kapalı'))
  }

  // Points the adapter at a ready Keycloak node for one entry request, then restores the configured address.
  // Tokens keep the realm's public issuer, so identity checks still use the configured address.
  async #onReadyServer(call) {
    if (!this.#servers) return call()
    const client = this.#client
    const configured = client.authServerUrl
    const node = await this.#servers.pick()
    if (this.#closed || owners.get(client) !== this) throw new Error('Oturum değişti')
    const restore = () => {
      if (this.#restoreServer !== restore) return
      if (client.authServerUrl === node) client.authServerUrl = configured
      this.#restoreServer = undefined
    }
    this.#restoreServer = restore
    client.authServerUrl = node
    try {
      return await call()
    } finally {
      restore()
    }
  }

  // returnPath: the in-app screen to open after sign-in. Unlisted or outside paths open the start screen.
  #openDesktop(kind, customOptions) {
    const create = kind === 'register' && typeof this.#client.createRegisterUrl === 'function'
      ? options => this.#client.createRegisterUrl(options)
      : options => this.#client.createLoginUrl(kind === 'register' ? {...options, action: 'register'} : options)
    if (typeof this.#client.createLoginUrl !== 'function') throw new Error('Masaüstü girişi desteklenmiyor')
    const base = customOptions ?? this.#entryOptions({kind})
    return this.#desktop.run(redirectUri => create({...base, redirectUri}))
  }

  // Ends a waiting desktop sign-in. Its listener closes and the state returns to guest.
  cancelLogin() { this.#desktop?.cancel() }

  get [IS_STALE_AUTH]() { return this.#staleAuth }

  [REOPEN_PAGE](returnPath) {
    if (this.#lastProvider && this.#providers.has(this.#lastProvider)) {
      this.#remember(returnPath)
      return this.loginWith(this.#lastProvider)
    }
    return this.login(returnPath === undefined ? undefined : {returnPath})
  }

  login(...args) {
    this.#dropRemoval()
    const refused = this.#refuseCredentials(args, {allowOrganization: true})
    if (refused) return refused
    let requestedOrganization
    if (args[0]?.organization !== undefined) {
      try {
        requestedOrganization = parseOrganizationKey(args[0].organization)
      } catch (error) {
        return Promise.reject(error)
      }
    }
    if (!this.#closed && this.#waiting()) {
      const retryAfter = Math.max(1, Math.ceil((this.state.retryAt - this.#clock.now()) / 1000))
      return Promise.reject(Object.assign(new Error('Yeniden denemeden önce bekleyin'), {retryAfter}))
    }
    const missing = this.#redirect('login')
    if (missing) return missing
    const over = this.#takeLoginQuota()
    if (over) return over
    let started, timedOut
    const promise = this.#run('login', async () => {
      this.#expectedProvider = undefined
      this.#brokeredProvider = undefined
      this.#expectedOrganization = requestedOrganization
      this.#rememberProvider()
      this.#remember(args[0]?.returnPath)
      const options = this.#entryOptions({kind: 'login', organization: requestedOrganization})
      await this.#onReadyServer(async () => {
        if (this.#extension) return this.#openExtension('login', options)
        if (this.#desktop) return this.#openDesktop('login', options)
        if (this.#app) return this.#openMobile('login', options)
        started = this.#markLoginStart()
        await this.#limitLogin(() => this.#client.login(options), () => { timedOut = this.#clock.now() })
      })
      if (this.#client.authenticated) {
        this.#reauth = false
        this.#staleAuth = false
      }
    }, state => {
      if (state.authenticated) this.#resume()
    })
    // A repeated call joins the running sign-in and gets the same promise. It is measured once.
    if (this.#measuredLogin?.run === promise) return this.#measuredLogin.result
    const result = promise.then(state => {
      this.#timeLogin(started, state.authenticated ? 'success' : 'failure')
      return state
    }, reason => {
      if (!this.#closed && started !== undefined) this.#remember()
      this.#timeLogin(started, timedOut === undefined ? 'failure' : 'timeout', timedOut)
      throw reason
    })
    this.#measuredLogin = {run: promise, result}
    return result
  }

  // Counts a new sign-in start for this application. A repeated call joins the running
  // sign-in and is not counted again. Over the limit Keycloak is not called and the
  // client gets the wait in the state and in the rejection.
  #takeLoginQuota() {
    if (!this.#loginQuota || this.#closed || this.#pending?.action === 'login') return undefined
    const {authServerUrl, realm, clientId} = this.#client
    const result = this.#loginQuota.take(LoginLimit.keyFor({authServerUrl, realm, clientId}))
    if (result.allowed) return undefined
    if (!this.#pending) this.#throttle(result.retryAfter)
    const error = new Error('Yeniden denemeden önce bekleyin')
    error.retryAfter = result.retryAfter
    return Promise.reject(error)
  }

  // The start time survives the redirect to Keycloak. Only a number is stored, never account data.
  #markLoginStart() {
    const now = this.#clock.now()
    if (this.#timings || this.#loginTimeout !== undefined) {
      try { this.#storage?.setItem(this.#loginStartKey(), String(now)) } catch {}
    }
    return now
  }

  #takeLoginStart() {
    try {
      const value = this.#storage?.getItem(this.#loginStartKey())
      if (value === null || value === undefined) return undefined
      this.#storage.removeItem(this.#loginStartKey())
      const started = Number(value)
      return Number.isFinite(started) && started <= this.#clock.now() ? started : undefined
    } catch { return undefined }
  }

  #limitLogin(call, onTimeout) {
    if (this.#loginTimeout === undefined) return call()
    let timer
    const limit = new Promise((_, reject) => {
      timer = this.#clock.setTimeout(() => {
        if (this.#loginLimit?.timer === timer) this.#loginLimit = undefined
        timedOutClients.add(this.#client)
        onTimeout()
        reject({error: 'temporarily_unavailable'})
      }, this.#loginTimeout)
      this.#loginLimit = {timer, stop: () => reject(new Error('İstemci kapalı'))}
    })
    let work
    try { work = Promise.resolve(call()) } catch (reason) { work = Promise.reject(reason) }
    const discardLate = () => {
      if (!timedOutClients.has(this.#client)) return
      this.#dropToken()
      timedOutClients.delete(this.#client)
    }
    work.then(discardLate, discardLate)
    return Promise.race([work, limit]).finally(() => {
      this.#clock.clearTimeout(timer)
      if (this.#loginLimit?.timer === timer) this.#loginLimit = undefined
    })
  }

  // Sign-in finished on this page, for example in a popup or a test adapter.
  // A timeout is measured at the moment the app gave up, not when a late answer arrives.
  #timeLogin(started, outcome, ended = this.#clock.now()) {
    if (started === undefined) return
    this.#takeLoginStart()
    if (!this.#timings) return
    this.#timings.record(outcome, Math.max(0, ended - started))
  }

  // Keycloak shows its own account chooser. Only a newly issued token counts as a new choice.
  // A cancelled or failed choice keeps the old session, but the call reports no selection.
  switchAccount() {
    let selected = false
    return this.#run('switchAccount', async () => {
      const client = this.#client
      const token = client.token, parsed = client.tokenParsed
      const previousExpected = this.#expectedProvider, previousBrokered = this.#brokeredProvider
      this.#expectedProvider = undefined
      this.#brokeredProvider = undefined
      try {
        await this.#onReadyServer(() => client.login({...this.#baseOptions(), prompt: 'select_account'}))
      } catch {
        this.#expectedProvider = previousExpected
        this.#brokeredProvider = previousBrokered
        return
      }
      selected = client.authenticated === true && (client.token !== token || client.tokenParsed !== parsed)
      if (selected) this.#reauth = false
      else {
        this.#expectedProvider = previousExpected
        this.#brokeredProvider = previousBrokered
      }
    }).then(state => {
      if (!selected || !state.authenticated) throw new Error('Hesap seçilmedi')
      this.#signedOut = false
      return state
    })
  }

  // The app reads the realm's identity providers outside the Keycloak adapter, for example from its own server.
  // Only enabled providers shown on the login page become options. Other fields never reach the view.
  async #providerRecords() {
    if (this.#closed) throw new Error('İstemci kapalı')
    const list = this.#identityProviders ? await this.#identityProviders() : []
    return Array.isArray(list) ? list : []
  }

  async #visibleProviders(records) {
    const list = records ?? await this.#providerRecords()
    const visible = new Map()
    // A provider closed or hidden in any entry stays closed, even if another entry says open.
    const closed = new Set()
    for (const item of list) {
      const alias = item?.alias
      if (typeof alias !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(alias)) continue
      if (item.enabled !== true || item.hideOnLogin === true) { closed.add(alias); continue }
      if (visible.has(alias)) continue
      const name = typeof item.displayName === 'string' ? item.displayName.trim() : ''
      visible.set(alias, name || alias)
    }
    for (const alias of closed) visible.delete(alias)
    return visible
  }

  async #availableProvider(alias) {
    if (!this.#enterprises.has(alias)) return (await this.#visibleProviders()).has(alias)
    let found = false
    for (const item of await this.#providerRecords()) {
      if (item?.alias !== alias) continue
      if (item.enabled !== true) return false
      found = true
    }
    return found
  }

  async identityProviders() {
    const visible = await this.#offeredProviders()
    return Object.freeze([...visible].map(([alias, label]) => Object.freeze({label, action: 'idp:' + alias})))
  }

  // A paused provider leaves the list until its pause ends. The healthy ones stay.
  async #offeredProviders(records) {
    const visible = await this.#visibleProviders(records)
    if (this.#outages) for (const alias of [...visible.keys()]) if (this.#outages.status(alias) === 'paused') visible.delete(alias)
    return visible
  }

  // Suggests the sign-in option whose verified domain equals the domain of the typed address.
  // The suggestion is only a hint. It starts nothing, stores nothing and proves no identity.
  // The organization still comes only from the verified token after Keycloak's sign-in.
  async loginSuggestion(email) {
    const records = await this.#providerRecords()
    const visible = await this.#offeredProviders(records)
    const alias = new DomainLogin(records, visible).providerFor(email)
    if (alias === null) return null
    return Object.freeze({label: visible.get(alias), action: 'idp:' + alias})
  }

  // No request goes to a paused provider. Only this provider is refused. The others stay open.
  #admitProvider(alias) {
    if (this.#outages && !this.#outages.allows(alias)) throw new Error('Sağlayıcı geçici olarak durduruldu')
  }

  // Measures the answer of one provider. A cancel or a rate limit is not an outage.
  async #providerLogin(alias, organization) {
    const options = {...this.#entryOptions({kind: 'login', organization, provider: alias}), idpHint: alias}
    try {
      await this.#client.login(options)
    } catch (reason) {
      if (this.#outages && !isCancelled(reason) && RetryWait.read(reason, this.#clock.now()) === undefined) this.#outages.record(alias, false)
      throw reason
    }
    if (this.#outages && this.#client.authenticated) this.#outages.record(alias, true)
  }

  // The provider saved before the redirect, if the return is recent. Only its name is read.
  #savedProviderAlias() {
    if (!this.#storage) return undefined
    try {
      const {alias, at} = JSON.parse(this.#storage.getItem(this.#providerKey()) ?? 'null') ?? {}
      if (typeof alias !== 'string' || !Number.isFinite(at) || at > Date.now() || Date.now() - at > 600000) return undefined
      return alias
    } catch {
      return undefined
    }
  }

  // Sends the browser to Keycloak, which hands off to the chosen provider. No credentials pass through here.
  async loginWith(target, ...extra) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (extra.length > 1 || hasCredentialField(target) || hasCredentialField(extra[0])) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    let requestedOrganization
    if (extra[0] !== undefined) {
      if (!isPlainObject(extra[0]) || Object.keys(extra[0]).some(key => key !== 'organization')) {
        throw new TypeError('Doğrudan parola girişi kapalı')
      }
      if (extra[0].organization !== undefined) {
        requestedOrganization = parseOrganizationKey(extra[0].organization)
      }
    }
    if (typeof target === 'string' && target.startsWith('idp:')) {
      const alias = target.slice(4)
      const visible = await this.#visibleProviders()
      if (!alias || !visible.has(alias)) throw new Error('Sağlayıcı kullanılamıyor')
      this.#admitProvider(alias)
      return this.#run('login', async () => {
        this.#brokeredProvider = alias
        this.#expectedProvider = alias
        this.#expectedOrganization = requestedOrganization
        this.#rememberProvider(alias)
        await this.#onReadyServer(() => this.#providerLogin(alias, requestedOrganization))
        if (this.#client.authenticated) {
          this.#reauth = false
          this.#staleAuth = false
        }
      })
    }
    if (typeof target === 'string' && this.#providers.has(target)) {
      if (requestedOrganization !== undefined) {
        const allowed = this.#organizations.get(target)
        if (allowed && !allowed.has(requestedOrganization)) throw new Error('Geçersiz kuruluş')
      }
      if (this.#identityProviders && !(await this.#availableProvider(target))) {
        throw new Error('Sağlayıcı kullanılamıyor')
      }
      this.#admitProvider(target)
      return this.#run('login', async () => {
        this.#expectedProvider = target
        this.#expectedOrganization = requestedOrganization
        this.#rememberProvider(target)
        this.#brokeredProvider = undefined
        await this.#onReadyServer(() => this.#providerLogin(target, requestedOrganization))
        if (this.#client.authenticated) {
          this.#reauth = false
          this.#staleAuth = false
        }
      })
    }
    if (this.#identityProviders) throw new Error('Sağlayıcı kullanılamıyor')
    throw new Error('Sağlayıcı izinli değil')
  }

  // The organization picks its provider from the fixed record. The answer must come back from that provider.
  loginToOrganization(organization) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    const alias = this.#enterprises.providerFor(organization)
    if (alias === undefined) return Promise.reject(new Error('Kuruluş kayıtlı değil'))
    return this.loginWith(alias).then(state => {
      // A live session of another organization may answer. #settle drops its token and reports "rejected".
      if (state.status === 'rejected') throw new Error('Kurumsal giriş doğrulanamadı')
      if (state.authenticated && this.#identity?.organization !== organization) {
        this.#identity = null
        this.#dropToken()
        this.#publish('rejected')
        throw new Error('Kurumsal giriş doğrulanamadı')
      }
      return state
    })
  }

  register(...args) {
    const refused = this.#refuseCredentials(args)
    if (refused) return refused
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (!this.#registrationAllowed) return Promise.reject(new Error('Kayıt kapalı'))
    if (!this.#registration) {
      if (!this.#app && !this.#navigate && typeof this.#client?.login !== 'function') {
        return Promise.reject(new RedirectUnavailable())
      }
      return Promise.reject(new Error('Kayıt kapalı'))
    }
    const missing = this.#redirect('register')
    if (missing) return missing
    return this.#run('register', () => {
      this.#remember(args[0]?.returnPath)
      return this.#onReadyServer(() => this.#extension ? this.#openExtension('register') : this.#desktop ? this.#openDesktop('register') : this.#app ? this.#openMobile('register') : this.#client.register(this.#entryOptions({kind: 'register'})))
    }, state => {
      if (state.authenticated) this.#resume()
    })
  }
  resetPassword() {
    if (!this.#resetPassword) return Promise.reject(new Error('Parola sıfırlama kapalı'))
    const missing = this.#redirect('resetPassword')
    if (missing) return missing
    return this.#run('resetPassword', () => this.#onReadyServer(async () => {
      const options = this.#baseOptions()
      if (typeof this.#client.resetPassword === 'function') {
        if (!this.#messageLimit.take('resetPassword')) return
        await this.#client.resetPassword(options)
        return
      }
      const target = this.#forgotCredentialsUrl(await this.#client.createLoginUrl(options))
      if (this.#closed) return
      const navigate = this.#navigate ?? (typeof globalThis.location?.assign === 'function'
        ? url => globalThis.location.assign(url)
        : undefined)
      if (!navigate) throw new Error('Yönlendirici bulunamadı')
      // Over the limit no new recovery message may start. The reply stays the same neutral guest state.
      if (!this.#messageLimit.take('resetPassword')) return
      await navigate(target)
    }))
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
  // Opens Keycloak's own page for a new set of recovery codes (application initiated action).
  // Keycloak shows the codes once, stores only hashes and deletes the old set when the new one is saved.
  // The codes never reach this client or its view state.
  recoveryCodes() {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    return this.#run('recoveryCodes', () =>
      this.#client.login({...this.#baseOptions(), action: 'CONFIGURE_RECOVERY_AUTHN_CODES'}))
  }
  // Seconds until a new verification email may be requested. Undefined when no verification is pending.
  verificationWait() {
    if (this.state.status !== 'unverified') return undefined
    return Math.max(0, Math.ceil((this.#verificationUntil - Date.now()) / 1000))
  }

  // Opens Keycloak's verify-email action. Keycloak sends the link only to the account's address.
  resendVerification() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending?.action === 'verifyEmail') return this.#pending.promise
    const wait = this.verificationWait()
    if (wait === undefined) return Promise.reject(new Error('Doğrulama beklenmiyor'))
    if (wait > 0) {
      return Promise.reject(Object.assign(new Error('Yeniden göndermek için bekleyin'), {retryAfter: wait}))
    }
    this.#verificationUntil = Date.now() + this.#verificationCooldown * 1000
    return this.#run('verifyEmail', () => this.#client.login({...this.#baseOptions(), action: 'VERIFY_EMAIL'}))
      .catch(error => {
        this.#verificationUntil = 0
        throw error
      })
  }

  // Keycloak asks for the password again, then mails a link to the new address.
  // The old address stays valid until that link is opened. The app never takes the address itself.
  changeEmail() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    const before = this.#identity
    if (!this.state.authenticated || !before) return Promise.reject(new Error('Giriş gerekli'))
    let failed = false
    return this.#run('changeEmail', async () => {
      try {
        await this.#client.login({...this.#baseOptions(), action: 'UPDATE_EMAIL', prompt: 'login'})
      } catch {
        failed = true
      }
      const after = this.#verified()
      if (failed || !after || after.issuer !== before.issuer || after.subject !== before.subject) {
        failed = true
        throw new Error('E-posta değiştirilemedi')
      }
    }).catch(error => {
      if (failed && !this.#closed && this.state.status === 'error') {
        const after = this.#verified()
        if (after && after.issuer === before.issuer && after.subject === before.subject) this.#settle('guest')
        else {
          try { this.#client.clearToken?.() } catch {}
          this.#publish('guest')
        }
      }
      throw failed ? new Error('E-posta değiştirilemedi') : error
    })
  }

  // The address Keycloak last confirmed for this account. A pending new address is never shown here.
  get email() {
    if (!this.state.authenticated) return null
    return this.#email
  }

  // Keycloak Account REST API with the current access token. The token never leaves this call.
  async #otpAccount(method, path = '') {
    const client = this.#client
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const base = accountOrigin(client)
    if (!base || typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    const url = base + '/realms/' + encodeURIComponent(client.realm) + '/account/credentials' + path
    const response = await this.#fetch(url, {method, redirect: 'error', credentials: 'omit', headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'}})
    if (!response?.ok) throw new Error('Hesap hizmeti yanıt vermedi')
    return method === 'GET' ? response.json() : undefined
  }

  // Ids of the authenticator app (OTP) links Keycloak holds for this user.
  async #authenticators() {
    const list = await this.#otpAccount('GET', '?type=otp')
    if (!Array.isArray(list)) throw new Error('Hesap hizmeti yanıt vermedi')
    return list.filter(item => item?.type === 'otp')
      .flatMap(item => Array.isArray(item.userCredentialMetadatas) ? item.userCredentialMetadatas : [])
      .map(meta => meta?.credential?.id).filter(id => typeof id === 'string' && id !== '')
  }

  static #changeKey = 'idpass:authenticator-change'

  #readChange() {
    try {
      const value = JSON.parse(this.#storage?.getItem(Idpass.#changeKey) ?? 'null')
      return value && typeof value.credentialId === 'string' ? value : null
    } catch { return null }
  }

  #dropChange() { try { this.#storage?.removeItem(Idpass.#changeKey) } catch {} }

  // Step 1 of a device change. Keycloak shows its own authenticator setup page (CONFIGURE_TOTP).
  // The old link stays until Keycloak accepts a code from the new device.
  changeAuthenticator(credentialId) {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    if (typeof credentialId !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(credentialId)) {
      return Promise.reject(new TypeError('Geçersiz doğrulayıcı'))
    }
    if (!this.#storage) return Promise.reject(new Error('Saklama alanı bulunamadı'))
    return this.#run('changeAuthenticator', async () => {
      await this.#client.updateToken(-1)
      const identity = this.#verified()
      if (!identity) throw new Error('Giriş gerekli')
      if (!(await this.#authenticators()).includes(credentialId)) throw new Error('Doğrulayıcı bulunamadı')
      if (this.#closed) return
      this.#storage.setItem(Idpass.#changeKey, JSON.stringify({...identity, credentialId}))
      this.#action = null
      try {
        await this.#client.login({...this.#baseOptions(), action: 'CONFIGURE_TOTP'})
      } catch (error) {
        this.#dropChange()
        throw error
      }
    })
  }

  // Step 2, after the redirect back. Removes the old link only after Keycloak saved the new device.
  // Resolves to 'replaced', 'kept' (old link stays usable) or 'none' (no change was started).
  async completeAuthenticatorChange() {
    await this.start()
    const change = this.#readChange()
    if (!change) return 'none'
    const identity = this.state.authenticated ? this.#identity : null
    const done = this.#action?.action === 'CONFIGURE_TOTP' && this.#action.status === 'success'
    if (!done || !identity || identity.issuer !== change.issuer || identity.subject !== change.subject) {
      this.#dropChange()
      return 'kept'
    }
    const ticket = this.ticket()
    let result = 'kept'
    await this.#run('completeAuthenticatorChange', async () => {
      await this.#client.updateToken(-1)
      const ids = await this.#authenticators()
      const others = ids.some(id => id !== change.credentialId)
      if (others && ids.includes(change.credentialId)) {
        if (typeof change.credentialId !== 'string' || !change.credentialId || ['.', '..'].includes(change.credentialId)) throw new Error('Geçersiz cihaz')
        const verified = this.#verified()
        if (!this.isCurrent(ticket) || verified?.issuer !== identity.issuer || verified.subject !== identity.subject) throw new Error('Oturum değişti')
        await this.#otpAccount('DELETE', '/' + encodeURIComponent(change.credentialId))
      }
      if (others) result = 'replaced'
      this.#dropChange()
      this.#action = null

    })
    return result
  }

  // Reads the verification requirement declared for a sensitive operation.
  verificationLevel(operation) {
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    return this.#verificationPolicy.levelFor(operation)
  }

  #resolveVerificationTarget(target) {
    if (target === undefined) {
      const maxAge = this.#policyMaxAge()
      return {level: maxAge === undefined ? null : new VerificationLevel({maxAge}), policyOnly: true}
    }
    if (isPlainObject(target) && Object.keys(target).length === 1 && Object.hasOwn(target, 'organization')) {
      const org = parseOrganizationKey(target.organization)
      const maxAge = this.#policyMaxAge({organization: org})
      return {level: maxAge === undefined ? null : new VerificationLevel({maxAge}), policyOnly: true, organization: org}
    }
    const base = target instanceof VerificationLevel
      ? target
      : (isPlainObject(target) ? VerificationLevel.from(target) : this.verificationLevel(target))
    const orgMaxAge = this.#policyMaxAge()
    const level = orgMaxAge !== undefined && (base.maxAge === undefined || orgMaxAge < base.maxAge)
      ? new VerificationLevel({
          maxAge: orgMaxAge,
          ...(base.acr.length > 0 ? {acr: [...base.acr]} : {}),
          ...(base.amr.length > 0 ? {amr: [...base.amr]} : {}),
        })
      : base
    return {level, policyOnly: false}
  }

  // Reports whether the live session already meets the operation's or organization's verification level without redirecting.
  isVerifiedFor(target) {
    if (arguments.length > 1 || hasCredentialField(target)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const {level, policyOnly, organization} = this.#resolveVerificationTarget(target)
    if (organization !== undefined && this.#identity?.organization !== organization) return false
    if (!this.state.authenticated || !this.#identity || this.#reauth || this.#staleAuth || this.#signedOut) return false
    const risk = this.#verified() ? this.#readRisk() : this.#lastRisk
    if (level === null) {
      if (risk !== 'high') return true
      const claims = this.#verificationClaims()
      return claims !== null && this.#riskPolicy.high.satisfies(claims, this.#now() / 1000)
    }
    const claims = this.#verificationClaims()
    const effective = policyOnly && risk === 'low' ? level : this.#riskLevel(level)
    return claims !== null && effective.satisfies(claims, this.#now() / 1000)
  }

  // Risk of the live session as Keycloak reported it in the verified token: 'high', 'low' or null without a session.
  get risk() {
    if (!this.#verified()) return null
    return this.#readRisk()
  }

  #readRisk() {
    // A live claim can raise the requirement. Only a verified session update can lower it.
    if (this.#lastRisk === 'high') return 'high'
    return this.#riskPolicy.riskOf(this.#client.tokenParsed, this.#client.idTokenParsed)
  }

  // The level the live session must meet. A high risk session needs the stricter level.
  // Without a verified token (an expired session) the last verified risk decides what Keycloak is asked for.
  #riskLevel(level) {
    const risk = this.#verified() ? this.#readRisk() : this.#lastRisk
    return this.#riskPolicy.levelFor(level, risk)
  }

  // Refreshes proof of identity at Keycloak before a sensitive action whenever current proof is stale or insufficient.
  verifyIdentity(target, ...extra) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (extra.length > 0 || hasCredentialField(target)) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    let resolved
    try {
      resolved = this.#resolveVerificationTarget(target)
    } catch (error) {
      return Promise.reject(error)
    }

    return this.start().then(async () => {
      if (this.#closed) throw new Error('İstemci kapalı')
      if (this.#pending) throw new Error('Başka işlem sürüyor')
      const priorStatus = this.state.status
      const expectedIdentity = this.#identity ??
        (priorStatus === 'unavailable' ? this.#unknownSession : null) ??
        (priorStatus === 'expired' ? this.#lastIdentity : null)
      if (!expectedIdentity || this.#signedOut || ['guest', 'unverified', 'rejected'].includes(priorStatus)) {
        throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
      }

      if (target === undefined) resolved = this.#resolveVerificationTarget(undefined)
      const {level, policyOnly, organization} = resolved
      if (organization !== undefined && expectedIdentity.organization !== organization) {
        throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
      }
      const currentRisk = this.#verified() ? this.#readRisk() : this.#lastRisk
      const effectiveLevel = level ?? (currentRisk === 'high' ? this.#riskPolicy.high : null)

      if (effectiveLevel === null) {
        await this.authorize()
        if (!this.state.authenticated ||
            this.#identity?.issuer !== expectedIdentity.issuer ||
            this.#identity?.subject !== expectedIdentity.subject ||
            this.#identity?.organization !== expectedIdentity.organization ||
            !this.isVerifiedFor(target)) {
          throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
        }
        return this.state
      }

      if (priorStatus === 'unavailable' || this.isVerifiedFor(target)) {
        try {
          await this.authorize()
        } catch (error) {
          if (error instanceof SessionStoreUnavailable || this.state.status === 'unavailable') throw error
          // Session became stale on Keycloak; fall through to interactive step-up verification.
        }
        if (this.state.authenticated &&
            this.#identity?.issuer === expectedIdentity.issuer &&
            this.#identity?.subject === expectedIdentity.subject &&
            this.#identity?.organization === expectedIdentity.organization &&
            this.isVerifiedFor(target)) {
          return this.state
        }
      }

      const missing = this.#redirect('login')
      if (missing) return missing

      let cancelled = false
      const priorToken = this.#client.token
      const priorAccess = this.#client.tokenParsed
      const priorId = this.#client.idTokenParsed
      const providerHint = expectedIdentity.provider ?? this.#lastProvider ?? undefined

      if (providerHint && this.#identityProviders && !(await this.#availableProvider(providerHint))) {
        throw new Error('Sağlayıcı kullanılamıyor')
      }
      await this.#run('reauthenticate', async () => {
        const riskLevel = policyOnly && (this.#verified() ? this.#readRisk() : this.#lastRisk) === 'low'
          ? effectiveLevel
          : this.#riskLevel(effectiveLevel)
        const options = policyOnly && riskLevel.acr.length === 0 && !this.#reauth
          ? this.#organizationPolicy.loginOptions(this.#baseOptions(), {
              organization: organization ?? this.#currentOrganization(),
              forceLogin: false,
            })
          : riskLevel.loginOptions(this.#baseOptions())
        if (options.maxAge === undefined && riskLevel.maxAge !== undefined) {
          options.maxAge = riskLevel.maxAge
        }
        if (providerHint) {
          options.idpHint = providerHint
          this.#expectedProvider = providerHint
        }
        if (this.#extension) {
          await this.#openExtension('login', options)
          return
        }
        if (this.#desktop) {
          await this.#openDesktop('login', options)
          return
        }
        if (this.#app) {
          await this.#openMobile('login', options)
          return
        }
        try {
          await this.#client.login(options)
        } catch {
          cancelled = true
          return
        }
        const issued = this.#client.authenticated === true &&
          (this.#client.token !== priorToken ||
           this.#client.tokenParsed !== priorAccess ||
           this.#client.idTokenParsed !== priorId)
        if (!issued) {
          cancelled = true
          return
        }
        this.#reauth = false
        this.#staleAuth = false
      })

      if (this.#app && this.#appState) return this.state

      if (cancelled) {
        if (priorStatus === 'expired' && !this.state.authenticated) {
          this.#lastIdentity = expectedIdentity
          this.#expire()
        }
        throw Object.assign(new Error('Ek doğrulama iptal edildi'), {code: 'REAUTH_CANCELLED'})
      }
      if (!this.state.authenticated || !this.#identity) {
        throw Object.assign(new Error('Ek doğrulama tamamlanmadı'), {code: 'REAUTH_FAILED'})
      }
      if (this.#identity.issuer !== expectedIdentity.issuer || this.#identity.subject !== expectedIdentity.subject ||
          this.#identity.organization !== expectedIdentity.organization) {
        throw Object.assign(new Error('Kimlik doğrulama farklı bir hesapla tamamlandı'), {code: 'IDENTITY_MISMATCH'})
      }
      if (!this.isVerifiedFor(target)) {
        throw Object.assign(new Error('Doğrulama düzeyi yetersiz'), {code: 'INSUFFICIENT_VERIFICATION'})
      }
      this.#signedOut = false
      return this.state
    })
  }

  // Credentials Keycloak holds for this user, as {id, type, removable}. Secrets are not part of the response.
  async #credentials() {
    const list = await this.#otpAccount('GET')
    if (!Array.isArray(list)) throw new Error('Hesap hizmeti yanıt vermedi')
    return list.flatMap(item => {
      if (!item || typeof item.type !== 'string') return []
      const metas = Array.isArray(item.userCredentialMetadatas) ? item.userCredentialMetadatas : []
      return metas.map(meta => meta?.credential)
        .filter(credential => credential && typeof credential.id === 'string' && credential.id !== '')
        .map(credential => ({id: credential.id, type: credential.type ?? item.type, removable: item.removeable !== false}))
    })
  }

  // A passkey may go only when another credential can still sign the user in on its own.
  static #signIn = new Set(['password', 'webauthn-passwordless'])

  #checkRemoval(credentials, credentialId) {
    const target = credentials.find(credential => credential.id === credentialId)
    if (!target || target.type !== 'webauthn-passwordless') throw new Error('Geçiş anahtarı bulunamadı')
    if (!target.removable) throw new Error('Geçiş anahtarı silinemez')
    if (!credentials.some(credential => credential.id !== credentialId && Idpass.#signIn.has(credential.type))) {
      throw new Error('Son giriş yolu silinemez')
    }
  }

  static #removalKey = 'idpass:passkey-removal'
  static #reauthWindow = 300

  #readRemoval() {
    try {
      const value = JSON.parse(this.#storage?.getItem(Idpass.#removalKey) ?? 'null')
      return value && typeof value.credentialId === 'string' && Number.isFinite(value.since) ? value : null
    } catch { return null }
  }

  #dropRemoval() { try { this.#storage?.removeItem(Idpass.#removalKey) } catch {} }

  // Step 1 of removing a lost passkey. Keycloak asks the user to sign in again (prompt=login, max_age=0).
  // Nothing is deleted before that new sign-in. The last sign-in method is never offered for removal.
  removePasskey(credentialId) {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    if (typeof credentialId !== 'string' || !PASSKEY_ID.test(credentialId)) {
      return Promise.reject(new TypeError('Geçersiz geçiş anahtarı'))
    }
    if (!this.#storage) return Promise.reject(new Error('Saklama alanı bulunamadı'))
    let refused = null
    const actor = this.#identity
    return this.#run('removePasskey', async () => {
      await this.#client.updateToken(-1)
      const identity = this.#verified()
      if (!identity) throw new Error('Giriş gerekli')
      try {
        this.#checkRemoval(await this.#credentials(), credentialId)
      } catch (error) {
        // A refused removal keeps the session open. Only the reason reaches the caller.
        refused = error
        return
      }
      if (this.#closed) return
      const latest = this.#verified()
      if (!actor || latest?.subject !== actor.subject || latest.issuer !== actor.issuer) throw new Error('Oturum değişti')
      const since = Math.floor(Date.now() / 1000)
      this.#storage.setItem(Idpass.#removalKey, JSON.stringify({...identity, credentialId, since, client: this.#client.clientId, prior: this.#client.tokenParsed?.auth_time}))
      try {
        await this.#client.login({...this.#baseOptions(), prompt: 'login', maxAge: 0})
      } catch (error) {
        this.#dropRemoval()
        throw error
      }
    }).then(state => {
      if (refused) throw new Error(refused.message)
      return state
    })
  }

  // Recheck the account before opening Keycloak's own confirmation. After its
  // redirect, verify the new list once. Never infer deletion from a redirect.
  async completePasskeyRemoval({confirm} = {}) {
    await this.start()
    const removal = this.#readRemoval()
    if (!removal) return 'none'
    this.#dropRemoval()
    const identity = this.state.authenticated ? this.#identity : null
    const fresh = () => {
      const authTime = this.#client.tokenParsed?.auth_time
      const now = Date.now() / 1000
      return removal.client === this.#client.clientId && now - removal.since <= Idpass.#reauthWindow &&
        Number.isFinite(removal.prior) && authTime > removal.prior && Number.isFinite(authTime) && authTime <= now && authTime >= removal.since && now - authTime <= Idpass.#reauthWindow
    }
    if (!identity || identity.issuer !== removal.issuer || identity.subject !== removal.subject || !fresh()) return 'kept'
    if (!PASSKEY_ID.test(removal.credentialId)) return 'kept'
    const ticket = this.ticket()
    let result = 'kept'
    if (removal.awaitingProvider === true) {
      await this.#run('completePasskeyRemoval', async () => {
        const after = await this.#credentials()
        if (this.isCurrent(ticket) && fresh() && after.some(c => Idpass.#signIn.has(c.type)) &&
            !after.some(c => c.id === removal.credentialId)) result = 'removed'
      })
      return result
    }
    if (typeof confirm !== 'function' ||
        await confirm(Object.freeze({subject: identity.subject, credentialId: removal.credentialId})) !== true ||
        !this.isCurrent(ticket) || !fresh()) return 'kept'
    await this.#run('completePasskeyRemoval', async () => {
      const before = await this.#credentials()
      if (!before.some(credential => credential.id === removal.credentialId)) {
        result = 'removed'
        return
      }
      try {
        this.#checkRemoval(before, removal.credentialId)
      } catch (error) {
        if (error.message === 'Son giriş yolu silinemez') { result = 'last'; return }
        throw error
      }
      if (!fresh()) return
      const verified = this.#verified()
      if (!this.isCurrent(ticket) || verified?.issuer !== identity.issuer || verified.subject !== identity.subject) throw new Error('Oturum değişti')
      this.#storage.setItem(Idpass.#removalKey, JSON.stringify({...removal, awaitingProvider: true}))
      try {
        await this.#client.login({...this.#baseOptions(), action: 'delete_credential:' + removal.credentialId})
        result = 'pending'
      } catch (error) {
        this.#dropRemoval()
        throw error
      }
    })
    return result
  }


  // Opens Keycloak's recovery code page (application initiated action CONFIGURE_RECOVERY_AUTHN_CODES).
  // prompt=login makes Keycloak ask for a fresh authentication first. Keycloak replaces the
  // previous code group only when the member saves the new one. Cancelling keeps the old group.
  // The codes stay on Keycloak's page and never reach this client or its view state.
  regenerateRecoveryCodes() {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    this.#action = null
    return this.#run('regenerateRecoveryCodes', () =>
      this.#client.login({...this.#baseOptions(), action: 'CONFIGURE_RECOVERY_AUTHN_CODES', prompt: 'login'}))
  }

  // Opens Keycloak's own authenticator app setup page (application initiated action CONFIGURE_TOTP).
  // Keycloak saves the method only after the first valid code. Closing or cancelling adds nothing.
  // The secret and the codes stay in Keycloak and never reach this client or its view state.
  configureAuthenticator() {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    this.#action = null
    return this.#run('configureAuthenticator', () =>
      this.#client.login({...this.#baseOptions(), action: 'CONFIGURE_TOTP'}))
  }

  // Sends the signed-in user to Keycloak's UPDATE_PASSWORD action. Keycloak asks for the current
  // password again when the sign-in is old, stores the new one and returns. The app never sees either.
  changePassword() {
    if (this.#signedOut || this.#reauth || !this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    this.#passwordChange = null
    return this.#run('changePassword', () => this.#client.login({...this.#baseOptions(), action: 'UPDATE_PASSWORD'}))
  }
  // Keycloak registers the passkey for the signed-in account. The app never sees key material.
  addPasskey() {
    if (!this.state.authenticated || this.#reauth || this.#signedOut) return Promise.reject(new Error('Giriş gerekli'))
    return this.#run('addPasskey', async () => {
      this.#passkeyResult = null
      await this.#client.login({...this.#baseOptions(), action: PASSKEY_ACTION})
    }).then(() => {
      if (this.#passkeyResult === 'error') throw new Error('Geçiş anahtarı eklenemedi')
      return this.#passkeyResult
    })
  }
  // Keycloak runs the registration for the signed-in account. The app never sees key material.
  registerPasskey() {
    if (!this.state.authenticated || this.#reauth || this.#signedOut) return Promise.reject(new Error('Giriş gerekli'))
    return this.#run('registerPasskey', async () => {
      this.#actionStatus = null
      await this.#client.login({...this.#baseOptions(), action: PASSKEY_ACTION})
    }).then(async () => {
      await this.#finishPasskey()
      return this.#passkey
    })
  }

  // The account's passkeys as Keycloak lists them: identifier, device label and creation time only.
  async listPasskeys() {
    if (!this.state.authenticated) throw new Error('Giriş gerekli')
    const ticket = this.ticket()
    await this.#client.updateToken?.(30)
    if (!this.isCurrent(ticket)) throw new Error('Oturum değişti')
    const body = await this.#otpAccount('GET', '?type=' + PASSKEY_TYPE + '&user-credentials=true')
    if (!this.isCurrent(ticket)) throw new Error('Oturum değişti')
    const keys = []
    for (const group of Array.isArray(body) ? body : []) {
      if (group?.type !== PASSKEY_TYPE) continue
      for (const meta of Array.isArray(group.userCredentialMetadatas) ? group.userCredentialMetadatas : []) {
        const credential = meta?.credential
        const id = typeof credential?.id === 'string' && PASSKEY_ID.test(credential.id) ? credential.id : ''
        const label = typeof credential?.userLabel === 'string' ? credential.userLabel.trim().slice(0, 100) : ''
        if (!id || !label) continue
        keys.push(Object.freeze({id, label, created: Number.isFinite(credential.createdDate) ? credential.createdDate : 0}))
      }
    }
    return Object.freeze(keys.sort((a, b) => a.created - b.created))
  }

  // Reads the action result once. A success without a listed, labelled key counts as an error.
  async #finishPasskey() {
    const status = this.#actionStatus
    this.#actionStatus = null
    if (!status || this.#closed) return
    if (status === 'cancelled') return this.#setPasskey({status: 'cancelled'})
    if (status !== 'success' || !this.state.authenticated) return this.#setPasskey({status: 'error'})
    try {
      const newest = (await this.listPasskeys()).at(-1)
      this.#setPasskey(newest ? {status: 'registered', label: newest.label} : {status: 'error'})
    } catch {
      this.#setPasskey({status: 'error'})
    }
  }

  #setPasskey(result) { if (!this.#closed) this.#passkey = Object.freeze(result) }

  refresh() { return this.#renew('refresh', 30) }
  // While the state is "unverified", asks Keycloak for a new token and reads email_verified from it.
  // The local token is never trusted. Only the server's answer ends the waiting screen.
  checkEmail() {
    if (this.#state.status !== 'unverified' && this.#pending?.action !== 'checkEmail') {
      return Promise.reject(new Error('E-posta doğrulaması beklenmiyor'))
    }
    return this.#renew('checkEmail', -1)
  }
  // Call before every protected action. The forced refresh lets Keycloak check and reset its idle limit.
  authorize() {
    if (!this.#reauth && !this.#staleAuth && (!this.#client.authenticated || this.state.status === 'unverified' || this.state.status === 'rejected')) return Promise.reject(new Error('Giriş gerekli'))
    return this.#renew('authorize', -1).then(state => {
      if (!state.authenticated || !this.state.authenticated) {
        throw new Error(this.#staleAuth ? 'Yeniden giriş gerekli' : 'Giriş gerekli')
      }
      return this.state
    })
  }

  // Re-verifies the session at Keycloak after a session-store outage. Never trusts local tokens.
  recheckSession() {
    if (arguments.length > 0) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return this.authorize()
  }

  // One channel per application: the realm's issuer and this client's id name it.
  #listen() {
    if (this.#closed || this.#channel || !this.#tabs) return
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.clientId !== 'string' || !client.clientId) return
    try {
      const channel = this.#tabs('idpass:' + base + '/realms/' + encodeURIComponent(client.realm) + '#' + client.clientId)
      channel.onmessage = event => this.#heard(event?.data)
      channel.unref?.()
      this.#channel = channel
    } catch {}
  }

  // Another tab of this application signed out. Its Keycloak session is already gone.
  // Two organizations can share one device and one application. Each event names its organization,
  // and a tab acts only on events of its own organization. An event without one is not organization-bound.
  #heard(data) {
    if (this.#closed || !data || typeof data !== 'object' || data.type !== 'idpass:state' || data.status !== 'guest') return
    const keys = Object.keys(data).length
    const scoped = Object.hasOwn(data, 'organization')
    if (keys !== (scoped ? 3 : 2)) return
    if (scoped && (typeof data.organization !== 'string' || data.organization === '')) return
    if ((scoped ? data.organization : null) !== this.#eventScope) return
    if (this.#pending?.action === 'logout') return
    this.#signedOut = true
    this.#identity = null
    this.#lastIdentity = null
    try { this.#client.clearToken?.() } catch {}
    if (this.state.status !== 'guest') this.#publish('guest')
  }

  // Sends only the state and the organization. Tokens and identity never leave this tab.
  #announce() {
    const message = {type: 'idpass:state', status: 'guest'}
    if (this.#eventScope !== null) message.organization = this.#eventScope
    try { this.#channel?.postMessage(message) } catch {}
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

  // Ends this device's Keycloak SSO session via a registered post-logout address and triggers registered back-channel logout notifications.
  logout(requested) {
    this.#dropRemoval()
    const target = this.#logoutTarget(requested)
    const active = this.#identity ?? this.#unknownSession
    if (!this.#closed && active) {
      this.#logoutSession = {issuer: active.issuer, subject: active.subject, sessionId: active.sessionId ?? this.#sessionId}
    }
    this.#unknownSession = null
    this.#signedOut = true
    this.#staleAuth = false
    this.#lastIdentity = null
    this.#lastOrganization = null
    this.#lastProvider = null
    if (!this.#closed && this.#pending?.action !== 'logout') this.#publish('logout')
    return this.#run('logout', async () => {
      this.#session++
      this.#announce()
      try {
        await this.#client.logout({redirectUri: target})
      } finally {
        this.#logoutSession = null
        this.#dropToken()
      }
    })
  }

  // Closes only the local session matching a verified shared-logout notification.
  receiveLogout({issuer, subject, sessionId} = {}) {
    if (this.#closed) return false
    const target = this.state.authenticated && this.#identity
      ? {issuer: this.#identity.issuer, subject: this.#identity.subject, sessionId: this.#sessionId}
      : (this.state.status === 'logout' ? this.#logoutSession : (this.#offline ?? this.#unknownSession))
    if (!target || typeof issuer !== 'string' || issuer !== target.issuer) return false
    const hasSubject = typeof subject === 'string' && subject !== ''
    const hasSession = typeof sessionId === 'string' && sessionId !== ''
    if ((subject !== undefined && subject !== null && !hasSubject) ||
        (sessionId !== undefined && sessionId !== null && !hasSession)) return false
    if (!hasSubject && !hasSession) return false
    if (hasSubject && subject !== target.subject) return false
    if (hasSession && sessionId !== target.sessionId) return false
    this.#logoutSession = null
    this.#unknownSession = null
    this.#signedOut = true
    if (this.#pending && this.#pending.action !== 'logout') this.#pending = undefined
    try { this.#client.clearToken?.() } catch {}
    if (!this.#closed && this.state.status !== 'logout' && this.state.status !== 'guest') {
      this.#publish('guest')
    }
    return true
  }

  // Applies a session event from another client or tab. Returns false and changes nothing
  // when the event's version or content is not recognized.
  receive(event) {
    if (this.#closed) return false
    if (event && typeof event === 'object' && event.type === 'session-ended') return this.#serverEnded(event)
    const decoded = decodeSessionEvent(event)
    if (!decoded) return false
    if (decoded.kind === 'ended') {
      this.#signedOut = true
      this.#lastIdentity = null
      try { this.#client.clearToken?.() } catch {}
      this.#publish('guest')
    } else {
      this.#end('session-expired')
    }
    return true
  }

  // Applies a LogoutRelay event: {type: 'session-ended', issuer, subject, session}.
  // Keycloak sent it after a logout on any cluster node. Only the named session ends.
  // An event for another session, person or realm changes nothing and returns false.
  #serverEnded(event) {
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm) return false
    if (event.issuer !== base + '/realms/' + encodeURIComponent(client.realm)) return false
    const text = value => typeof value === 'string' && value !== '' ? value : undefined
    const session = text(event.session), subject = text(event.subject)
    if (!session && !subject) return false
    // keycloak-js keeps the parsed tokens until clearToken, also after a token-only expiry.
    const tokens = [client.tokenParsed, client.idTokenParsed, client.refreshTokenParsed]
      .filter(token => token && typeof token === 'object' && token.iss === event.issuer)
    if (tokens.length === 0) return false
    const own = name => [...new Set(tokens.map(token => text(token[name])).filter(Boolean))]
    // Keycloak 26 names the session with sid. Older tokens carry session_state.
    const sids = own('sid').length ? own('sid') : own('session_state'), subs = own('sub')
    if (subs.length !== 1 || sids.length > 1) return false
    if (subject && subject !== subs[0]) return false
    if (session ? sids[0] !== session : !subject) return false
    if (this.#pending?.action === 'logout') return true
    this.#signedOut = true
    this.#reauth = true
    this.#dropToken()
    this.#identity = null
    if (this.state.status !== 'guest' || this.state.reason !== 'signed-out') this.#publish('guest', 'signed-out')
    return true
  }

  // Lists the signed-in person's devices and open sessions. Keycloak picks the person from the
  // bearer token, and the answer is dropped if the sign-in changed while it was loading.
  async sessions() {
    await this.authorize()
    const ticket = this.ticket(), identity = this.#identity
    if (ticket === undefined || !identity) throw new Error('Giriş gerekli')
    const devices = await this.#account.devices()
    if (!this.isCurrent(ticket) || this.#identity?.issuer !== identity.issuer ||
        this.#identity?.subject !== identity.subject) throw new Error('Oturum değişti')
    return devices
  }

  // Signed-in person's open sessions on all devices. Items carry no session ids or tokens.
  async openSessions() {
    const {ticket, identity} = await this.#signedIn()
    const sessions = await this.#remote.list(identity)
    this.#same(ticket, identity)
    return sessions
  }

  // Ends one session that openSessions() listed. Other sessions, including this one, stay open.
  async endSession(session) {
    const {ticket, identity} = await this.#signedIn()
    const owner = this.#remote.owner(session)
    if (!owner) throw new Error('Oturum bulunamadı')
    if (owner.issuer !== identity.issuer || owner.subject !== identity.subject) {
      throw new Error('Oturum bu hesaba ait değil')
    }
    // Keycloak lists only the bearer's own sessions. That fresh list is the ownership proof.
    const live = await this.#remote.find(owner.id)
    this.#same(ticket, identity)
    if (!live) throw new Error('Oturum bulunamadı')
    if (live.current) throw new Error('Bu cihazdan çıkmak için çıkışı kullanın')
    await this.#remote.end(owner.id)
    this.#same(ticket, identity)
  }

  async #signedIn() {
    if (this.#closed) throw new Error('İstemci kapalı')
    await this.start()
    await this.authorize()
    const ticket = this.ticket(), identity = this.#identity
    if (ticket === undefined || !identity) throw new Error('Giriş gerekli')
    return {ticket, identity}
  }

  #same(ticket, identity) {
    if (!this.isCurrent(ticket) || this.#identity?.issuer !== identity.issuer ||
        this.#identity?.subject !== identity.subject) throw new Error('Oturum değişti')
  }

  // Temporarily closes another person's account to new sign-ins.
  // The app asks its own question first. Keycloak then checks the signed-in admin's session and role.
  // A cancelled question or a refused request leaves the account as it was.
  async freezeAccount(subject, {confirm} = {}) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (typeof subject !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(subject)) throw new TypeError('Geçersiz kullanıcı numarası')
    if (typeof confirm !== 'function') throw new TypeError('Onay işlevi gerekli')
    if (!this.state.authenticated || !this.#identity) throw new Error('Giriş gerekli')
    if (subject === this.#identity.subject) throw new Error('Kendi hesabınızı donduramazsınız')
    const ticket = this.ticket()
    const {issuer, subject: actor} = this.#identity
    const current = () => this.isCurrent(ticket) && this.#identity?.issuer === issuer && this.#identity?.subject === actor
    if (await confirm() !== true) return Object.freeze({subject, status: 'cancelled'})
    if (!current()) throw new Error('Oturum değişti')
    await this.authorize()
    if (!this.isCurrent(ticket)) throw new Error('Oturum değişti')
    await this.#users.disable(subject, current)
    return Object.freeze({subject, status: 'frozen'})
  }

  // Ends every Keycloak session of the signed-in person, then this device's session.
  // Keycloak takes the person from the access token, so other accounts stay signed in.
  logoutAll() {
    this.#dropRemoval()
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    const actor = this.#identity
    const current = () => {
      const identity = this.#verified()
      return !this.#closed && owners.get(this.#client) === this && this.#pending?.action === 'logoutAll' &&
        actor && identity && actor.issuer === identity.issuer && actor.subject === identity.subject
    }
    return this.#run('logoutAll', async () => {
      if (!current()) throw new Error('Oturum değişti')
      await this.#client.updateToken(-1)
      if (!current()) throw new Error('Oturum değişti')
      await this.#sessions.endOthers()
      if (!current()) throw new Error('Oturum değişti')
      this.#signedOut = true
      this.#session++
      const token = this.#client.token
      try {
        await this.#client.logout({redirectUri: this.#returnTo})
      } finally {
        if (current() && token === this.#client.token) this.#client.clearToken?.()
      }
    })
  }

  // The connection dropped. The old sign-in stops counting at once: ticket() is empty
  // and protected work waits. The refresh token stays so the session can be checked again.
  #disconnect() {
    if (this.#closed || this.#pending || this.#state.status === 'offline') return
    const state = this.#state
    const live = state.authenticated || state.status === 'unavailable' ||
      (state.status === 'expired' && state.reason === 'token-expired')
    if (!live && state.status !== 'guest') return
    const prior = this.#identity ?? this.#unknownSession
    this.#offline = {
      live,
      sessionId: this.#sessionId ?? this.#unknownSession?.sessionId ?? null,
      subject: prior?.subject,
      issuer: prior?.issuer,
    }
    this.#publish('offline')
  }

  #clearReconnectTimer() {
    if (this.#reconnectTimer === undefined) return
    this.#clock.clearTimeout(this.#reconnectTimer)
    this.#reconnectTimer = undefined
  }

  // The connection is back. Only Keycloak's answer to a forced refresh restores the session.
  // A session ended or revoked during the outage never comes back from the local token.
  async #reconnect() {
    if (this.#closed || this.#state.status !== 'offline') return this.state
    const before = this.#offline
    if (!before?.live) {
      this.#publish('guest')
      return this.state
    }
    if (before.ended) {
      this.#dropToken()
      if (before.ended === 'signed-out') this.#publish('guest', 'signed-out')
      else {
        this.#reauth = true
        this.#publish('expired', 'session-expired')
      }
      return this.state
    }
    reconnectingClients.add(this.#client)
    this.#publish('reconnecting')
    const generation = this.#session
    // keycloak-js can wait indefinitely for its session iframe after a network loss.
    // Keep logout polling enabled. If the session cannot be checked, require a fresh login.
    this.#clearReconnectTimer()
    const timer = this.#clock.setTimeout(() => {
      if (this.#reconnectTimer !== timer) return
      this.#clearReconnectTimer()
      if (this.#closed || generation !== this.#session) return
      this.#end('session-expired')
      this.#dropToken()
    }, 10000)
    this.#reconnectTimer = timer
    try {
      await this.#callUpdateToken(-1)
    } catch (reason) {
      if (this.#closed || generation !== this.#session) return this.state
      if (SessionVerification.isTemporaryOutage(reason) && this.#client.authenticated &&
          before.issuer && before.subject && !this.#signedOut && !this.#reauth) {
        this.#pauseForOutage({issuer: before.issuer, subject: before.subject, sessionId: before.sessionId})
        return this.state
      }
      this.#end('session-expired')
      this.#dropToken()
      return this.state
    } finally {
      if (this.#reconnectTimer === timer) this.#clearReconnectTimer()
      if (this.#closed || this.#signedOut || this.#reauth) this.#dropToken()
      reconnectingClients.delete(this.#client)
    }
    if (this.#closed || generation !== this.#session) return this.state
    const identity = this.#verified()
    if (identity && before.subject !== undefined &&
        (identity.subject !== before.subject || identity.issuer !== before.issuer)) {
      this.#dropToken()
      this.#publish('guest')
      return this.state
    }
    this.#settle('guest')
    return this.state
  }

  // Opaque marker for the current sign-in. It changes when the session ends.
  ticket() { return this.state.authenticated ? this.#session : undefined }
  isCurrent(ticket) { return ticket !== undefined && this.ticket() === ticket }
  loadProfile() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    return this.#userProfile.load()
  }
  updateProfile(changes) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    return this.#userProfile.update(changes)
  }
  close() {
    if (this.#closed) return
    this.#restoreServer?.()
    this.#stopWait()
    // A sign-in still waiting for Keycloak keeps no timer. Its promise ends as closed.
    const limit = this.#loginLimit
    this.#loginLimit = undefined
    if (limit) {
      this.#clock.clearTimeout(limit.timer)
      limit.stop()
    }
    this.#closed = true
    this.#detachReceiver?.()
    this.#detachReceiver = undefined
    this.#passkey = Object.freeze({status: 'idle'})
    this.#navigate = undefined
    this.#page?.removeEventListener('visibilitychange', this.#onVisible)
    this.#page = undefined
    this.#clearReconnectTimer()
    this.#network?.removeEventListener('offline', this.#onNetwork)
    this.#network?.removeEventListener('online', this.#onNetwork)
    this.#network = undefined
    this.#offline = undefined
    if (this.#sessionStore && this.#onSessionStore) {
      for (const type of ['unavailable', 'down', 'ready', 'up']) {
        this.#sessionStore.removeEventListener?.(type, this.#onSessionStore)
      }
    }
    this.#sessionStore = undefined
    this.#onSessionStore = undefined
    this.#unknownSession = null
    this.#appState = undefined
    this.#expectedProvider = undefined
    this.#expectedOrganization = undefined
    this.#brokeredProvider = undefined
    this.#desktop?.cancel()
    this.#extension?.[CLEAR]({closed: true, abortActive: true})
    this.#identity = null
    this.#sessionId = null
    this.#logoutSession = null
    this.#lastIdentity = null
    this.#lastOrganization = null
    this.#lastProvider = null
    this.#staleAuth = false
    this.#userProfile.close()
    this.#shared = null
    this.#roles = null
    verifiedProfiles.delete(this)
    this.#state = AuthState.CLOSED
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    this.#passwordChange = null
    this.#action = null
    // Release only this instance's callbacks. A later owner of the adapter keeps its own.
    for (const key of HOOKS) if (this.#client[key] === this.#hooks[key]) this.#client[key] = undefined
    if (owners.get(this.#client) === this) owners.delete(this.#client)
    this.#callbackFailed = false
    this.#errorCode = undefined
    const channel = this.#channel
    this.#channel = null
    if (channel) {
      channel.onmessage = null
      try { channel.close() } catch {}
    }
    this.#profile?.close()
    for (const {listener} of listeners) listener(this.#state)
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
    const cancelled = new Promise(resolve => { flow.cancel = resolve })
    this.#flow = flow
    try {
      const authUrl = BrowserExtension.#checkAuthUrl(await createUrl(), this.#returnTo)
      if (this.#closed || flow.done) return false
      flow.state = authUrl.searchParams.get('state')
      const context = Object.freeze({extensionId: this.#id, redirectUri: this.#returnTo})
      let verified
      if (this.#launchWebAuthFlow) {
        const callbackUrl = await Promise.race([this.#launchWebAuthFlow(authUrl.href, context), cancelled])
        if (this.#closed || flow.done) return false
        verified = BrowserExtension.#checkCallbackUrl(callbackUrl, this.#returnTo, flow.state)
      } else {
        const wait = new Promise(resolve => { flow.resolve = resolve })
        await Promise.race([this.#openAuth(authUrl.href, context), cancelled])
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
    flow.cancel()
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

// Separates Keycloak's Account REST endpoint (/realms/{realm}/account) from the headless profile UI.
export class KeycloakAccountGateway {
  #client
  #fetch

  constructor(client, {fetch} = {}) {
    if (!client || typeof client !== 'object') throw new TypeError('Geçersiz kimlik bağdaştırıcısı')
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    this.#client = client
    this.#fetch = fetch
  }

  #endpoint(identity) {
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        !identity || typeof identity.issuer !== 'string' || typeof identity.subject !== 'string' || !identity.subject) {
      throw new Error('Geçersiz hesap adresi')
    }
    const expectedIssuer = base + '/realms/' + encodeURIComponent(client.realm)
    if (identity.issuer !== expectedIssuer) throw new Error('Geçersiz hesap adresi')
    const url = new URL(expectedIssuer + '/account')
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')))) {
      throw new Error('Geçersiz hesap adresi')
    }
    return url.href
  }

  #bearerToken() {
    const token = this.#client.token
    if (!this.#client.authenticated || typeof token !== 'string' || !token.trim()) {
      throw new Error('Giriş gerekli')
    }
    return token
  }

  #request(url, init) {
    if (this.#fetch) return this.#fetch(url, init)
    if (typeof globalThis.fetch === 'function') return globalThis.fetch(url, init)
    throw new Error('Ağ istemcisi bulunamadı')
  }

  async read(identity) {
    const endpoint = this.#endpoint(identity)
    const token = this.#bearerToken()
    let response, body
    try {
      response = await this.#request(endpoint, {
        method: 'GET',
        headers: {Accept: 'application/json', Authorization: `Bearer ${token}`},
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      })
      if (!response?.ok) throw new Error('HTTP')
      body = await response.json()
    } catch {
      throw new Error('Profil bilgileri alınamadı')
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error('Profil bilgileri alınamadı')
    }
    const subject = body.id ?? body.sub
    if (subject !== undefined && subject !== identity.subject) {
      throw new Error('Profil kimliği eşleşmedi')
    }
    return Object.freeze({
      username: typeof body.username === 'string' ? body.username : undefined,
      email: typeof body.email === 'string' ? body.email : undefined,
      firstName: typeof body.firstName === 'string' ? body.firstName : '',
      lastName: typeof body.lastName === 'string' ? body.lastName : '',
    })
  }

  async write(identity, {username, email, firstName, lastName}) {
    const endpoint = this.#endpoint(identity)
    const token = this.#bearerToken()
    const payload = {firstName, lastName}
    if (typeof email === 'string' && email) payload.email = email
    if (typeof username === 'string' && username) payload.username = username
    let response
    try {
      response = await this.#request(endpoint, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      })
    } catch {
      throw new Error('Profil adı güncellenemedi')
    }
    if (!response?.ok) throw new Error('Profil adı güncellenemedi')
  }
}

// Headless user profile model. Exposes only permitted account fields and verifies updates at the provider.
export class UserProfile {
  static get ALLOWED_FIELDS() { return ALLOWED_PROFILE_FIELDS }
  static get EDITABLE_FIELDS() { return EDITABLE_PROFILE_FIELDS }
  static get FIELDS() { return PROFILE_FIELD_SPECS }

  #auth
  #gateway
  #data = null
  #listeners = new Set()
  #pending = null
  #closed = false
  #unsubscribe
  #editable = EDITABLE_PROFILE_FIELDS
  #owned = new Set()
  #fields = PROFILE_FIELD_SPECS

  // directory: the corporate directory that owns some fields. Those fields are updated only in the directory.
  constructor(auth, gateway, {directory} = {}) {
    if (!(auth instanceof Idpass)) throw new TypeError('Geçersiz kimlik istemcisi')
    if (!gateway || typeof gateway.read !== 'function' || typeof gateway.write !== 'function') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    if (directory !== undefined && directory !== null && !(directory instanceof DirectoryAccounts)) {
      throw new TypeError('Geçersiz dizin bağlantısı')
    }
    if (directory) {
      this.#owned = new Set(directory.owned)
      this.#editable = Object.freeze(EDITABLE_PROFILE_FIELDS.filter(field => !this.#owned.has(field)))
      this.#fields = Object.freeze(Object.fromEntries(Object.entries(PROFILE_FIELD_SPECS).map(([field, spec]) =>
        [field, this.#owned.has(field) ? Object.freeze({...spec, editable: false}) : spec])))
    }
    this.#auth = auth
    this.#gateway = gateway
    this.#unsubscribe = auth.subscribe(state => {
      if (!state.authenticated) this.clear()
    })
  }

  get allowedFields() { return ALLOWED_PROFILE_FIELDS }
  get editableFields() { return this.#editable }
  get fields() { return this.#fields }
  get data() { return this.#data }

  subscribe(listener) {
    if (this.#closed) throw new Error('Profil kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz dinleyici')
    this.#listeners.add(listener)
    listener(this.#data)
    return () => this.#listeners.delete(listener)
  }

  #publish(next) {
    if (this.#closed) return
    if (this.#data === next) return
    if (this.#data && next &&
        this.#data.firstName === next.firstName &&
        this.#data.lastName === next.lastName &&
        this.#data.displayName === next.displayName &&
        this.#data.email === next.email) {
      return
    }
    this.#data = next
    for (const listener of [...this.#listeners]) listener(this.#data)
  }

  clear() {
    this.#publish(null)
  }

  #guardSession(ticket, before) {
    if (this.#closed) throw new Error('Profil kapalı')
    const current = this.#auth.identity
    if (!this.#auth.isCurrent(ticket) || !current ||
        current.issuer !== before.issuer || current.subject !== before.subject) {
      this.clear()
      throw new Error('Oturum değişti')
    }
  }

  #serialize(task) {
    if (this.#closed) return Promise.reject(new Error('Profil kapalı'))
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const promise = Promise.resolve().then(task).finally(() => {
      if (this.#pending === promise) this.#pending = null
    })
    this.#pending = promise
    return promise
  }

  async #callProvider(ticket, before, operation) {
    this.#guardSession(ticket, before)
    let result
    try {
      result = await operation()
    } catch (error) {
      this.#guardSession(ticket, before)
      throw error
    }
    this.#guardSession(ticket, before)
    return result
  }

  load() {
    const ticket = this.#auth.ticket()
    const before = this.#auth.identity
    return this.#serialize(async () => {
      await this.#auth.authorize()
      if (this.#closed) throw new Error('Profil kapalı')
      if (ticket === undefined || !before) throw new Error('Giriş gerekli')
      const raw = await this.#callProvider(ticket, before, () => this.#gateway.read(before))
      const projected = projectAllowedProfile(raw)
      this.#guardSession(ticket, before)
      this.#publish(projected)
      return projected
    })
  }

  update(changes) {
    const ticket = this.#auth.ticket()
    const before = this.#auth.identity
    return this.#serialize(async () => {
      await this.#auth.authorize()
      if (this.#closed) throw new Error('Profil kapalı')
      const shape = validateUpdateShape(changes)
      if (Object.keys(changes).some(field => this.#owned.has(field))) {
        throw new Error('Bu alan kurum dizininden gelir')
      }
      if (ticket === undefined || !before) throw new Error('Giriş gerekli')

      const current = await this.#callProvider(ticket, before, () => this.#gateway.read(before))
      const {firstName, lastName} = resolveUpdatedNames(changes, shape, current)

      await this.#callProvider(ticket, before, () => this.#gateway.write(before, {
        username: current.username,
        email: current.email,
        firstName,
        lastName,
      }))

      await this.#callProvider(ticket, before, () => this.#auth.authorize())
      const verified = await this.#callProvider(ticket, before, () => this.#gateway.read(before))

      if (verified.firstName !== firstName || verified.lastName !== lastName) {
        throw new Error('Profil adı doğrulanamadı')
      }
      const projected = projectAllowedProfile(verified)
      this.#guardSession(ticket, before)
      this.#publish(projected)
      return projected
    })
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    const hadData = this.#data !== null
    this.#data = null
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    if (hadData) {
      for (const listener of listeners) listener(null)
    }
  }
}

// Keycloak Account REST API connection. Returns only display fields: no session ids or tokens.
export class KeycloakUsers {
  #client
  #fetch

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  #url(subject) {
    if (!subject || subject === "." || subject === "..") throw new Error("Geçersiz kişi")
    const client = this.#client
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    return base + '/admin/realms/' + encodeURIComponent(client.realm) + '/users/' + encodeURIComponent(subject)
  }

  async #request(subject, method, body) {
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const headers = {Authorization: 'Bearer ' + this.#client.token, Accept: 'application/json'}
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    const response = await this.#fetch(this.#url(subject), {
      method, headers, credentials: 'omit', redirect: 'error',
      ...(body === undefined ? {} : {body: JSON.stringify(body)}),
    })
    if (response?.status === 403 || response?.status === 401) throw new Error('Kimlik sağlayıcı izin vermedi')
    if (response?.status === 404) throw new Error('Kullanıcı bulunamadı')
    if (!response?.ok) throw new Error('Kimlik sağlayıcı yanıt vermedi')
    return response
  }

  async #read(subject) {
    const user = await (await this.#request(subject, 'GET')).json()
    if (!user || typeof user !== 'object' || user.id !== subject || typeof user.enabled !== 'boolean') {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    return user
  }

  // Send only the changed flag to avoid overwriting concurrent profile edits. Reads it again to confirm.
  async disable(subject, current = () => true) {
    const token = this.#client.token
    const url = this.#url(subject)
    const check = () => {
      if (!current() || this.#client.token !== token || this.#url(subject) !== url) throw new Error('Oturum değişti')
    }
    check()
    const user = await this.#read(subject)
    check()
    if (user.enabled) await this.#request(subject, 'PUT', {enabled: false})
    check()
    if ((await this.#read(subject)).enabled !== false) throw new Error('Hesap dondurulamadı')
    check()
  }
}

export class KeycloakSessions {
  #client
  #fetch

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  // Ends every session of this person except the current one. The caller ends the current one.
  async endOthers() {
    const client = this.#client
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    const url = base + '/realms/' + encodeURIComponent(client.realm) + '/account/sessions'
    const response = await this.#fetch(url, {
      method: 'DELETE', redirect: 'error',
      headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'},
      credentials: 'omit',
    })
    if (!response?.ok) throw new Error('Hesap hizmeti yanıt vermedi')
  }
}

export class RemoteSessions {
  #client
  #fetch
  #owners = new WeakMap()

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  #url(path) {
    const client = this.#client
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    return base + '/realms/' + encodeURIComponent(client.realm) + '/account/sessions' + path
  }

  async #request(method, path) {
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const url = this.#url(path)
    try {
      const response = await this.#fetch(url, {
        method,
        headers: {Authorization: 'Bearer ' + this.#client.token, Accept: 'application/json'},
        credentials: 'omit', redirect: 'error',
      })
      if (!response?.ok) throw new Error()
      return method === 'GET' ? await response.json() : undefined
    } catch {
      throw new Error('Hesap hizmeti yanıt vermedi')
    }
  }

  // Keycloak 26 groups sessions by device. Each session gets its device's fields.
  async #raw() {
    const body = await this.#request('GET', '/devices')
    if (!Array.isArray(body)) throw new Error('Hesap hizmeti yanıt vermedi')
    return body.flatMap(device => (Array.isArray(device?.sessions) ? device.sessions : [])
      .filter(item => typeof item?.id === 'string' && item.id)
      .map(item => ({...item, os: device.os, osVersion: device.osVersion, device: device.device,
        mobile: device.mobile, browser: item.browser ?? device.browser})))
  }

  async list(identity) {
    return Object.freeze((await this.#raw()).map(item => {
      const view = RemoteSessions.#view(item)
      this.#owners.set(view, Object.freeze({id: item.id, issuer: identity.issuer, subject: identity.subject}))
      return view
    }))
  }

  owner(session) {
    return session !== null && typeof session === 'object' ? this.#owners.get(session) : undefined
  }

  async find(id) {
    const item = (await this.#raw()).find(candidate => candidate.id === id)
    return item ? {current: item.current === true} : null
  }

  end(id) {
    if (typeof id !== "string" || !id || id === '.' || id === '..') throw new Error('Geçersiz oturum')
    return this.#request('DELETE', '/' + encodeURIComponent(id))
  }

  static #text(value) { return typeof value === 'string' && value ? value : null }
  // Keycloak sends seconds. The view gets milliseconds for Date.
  static #time(value) { return Number.isFinite(value) && value > 0 ? value * 1000 : null }

  static #view(item) {
    return Object.freeze({
      os: RemoteSessions.#text(item.os),
      osVersion: RemoteSessions.#text(item.osVersion),
      browser: RemoteSessions.#text(item.browser),
      device: RemoteSessions.#text(item.device),
      mobile: item.mobile === true,
      ipAddress: RemoteSessions.#text(item.ipAddress),
      started: RemoteSessions.#time(item.started),
      lastAccess: RemoteSessions.#time(item.lastAccess),
      expires: RemoteSessions.#time(item.expires),
      current: item.current === true,
      apps: Object.freeze((Array.isArray(item.clients) ? item.clients : [])
        .map(app => RemoteSessions.#text(app?.clientName) ?? RemoteSessions.#text(app?.clientId))
        .filter(Boolean)),
    })
  }
}

export class AccountSessions {
  #client
  #fetch

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  async devices() {
    const client = this.#client
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    let body
    try {
      const response = await this.#fetch(base + '/realms/' + encodeURIComponent(client.realm) + '/account/sessions/devices', {
        method: 'GET',
        headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'},
        credentials: 'omit', redirect: 'error',
      })
      if (!response?.ok) throw new Error()
      body = await response.json()
    } catch {
      throw new Error('Hesap hizmeti yanıt vermedi')
    }
    if (!Array.isArray(body)) throw new Error('Hesap hizmeti yanıt vermedi')
    return Object.freeze(body.map(device => AccountSessions.#device(device)))
  }

  static #text(value) { return typeof value === 'string' && value ? value : null }
  // Keycloak sends seconds. The view gets milliseconds for Date.
  static #time(value) { return Number.isFinite(value) && value > 0 ? value * 1000 : null }

  static #device(device) {
    const sessions = (Array.isArray(device?.sessions) ? device.sessions : []).map(session => Object.freeze({
      browser: AccountSessions.#text(session?.browser),
      ipAddress: AccountSessions.#text(session?.ipAddress),
      started: AccountSessions.#time(session?.started),
      lastAccess: AccountSessions.#time(session?.lastAccess),
      expires: AccountSessions.#time(session?.expires),
      current: session?.current === true,
      apps: Object.freeze((Array.isArray(session?.clients) ? session.clients : [])
        .map(app => AccountSessions.#text(app?.clientName) ?? AccountSessions.#text(app?.clientId))
        .filter(Boolean)),
    }))
    const times = sessions.map(session => session.lastAccess).filter(time => time !== null)
    return Object.freeze({
      os: AccountSessions.#text(device?.os),
      osVersion: AccountSessions.#text(device?.osVersion),
      browser: AccountSessions.#text(device?.browser),
      device: AccountSessions.#text(device?.device),
      mobile: device?.mobile === true,
      current: device?.current === true || sessions.some(session => session.current),
      lastAccess: times.length ? Math.max(...times) : AccountSessions.#time(device?.lastAccess),
      sessions: Object.freeze(sessions),
    })
  }
}

const RETURN_TTL = 30 * 60 * 1000

function defaultStorage() {
  try { return globalThis.sessionStorage ?? null } catch { return null }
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
// The page is one screen: close() stops its running load and no later result reaches it.
export class ProtectedPage {
  #auth
  #load
  #content = null
  #listeners = new Set()
  #path
  #closed = false
  #stop
  #loads = new Set()

  // path: this page's in-app address. After sign-in the user returns here if the client lists it.
  constructor(auth, load, {path} = {}) {
    this.#auth = auth
    this.#load = load
    this.#path = path
    this.#stop = auth.subscribe(state => { if (!state.authenticated) this.clear() })
  }

  get content() { return this.#content }
  get closed() { return this.#closed }

  subscribe(listener) {
    if (this.#closed) throw new Error('Ekran kapalı')
    this.#listeners.add(listener)
    listener(this.#content)
    return () => this.#listeners.delete(listener)
  }

  clear() {
    if (this.#closed || this.#content === null) return
    this.#content = null
    for (const listener of [...this.#listeners]) listener(null)
  }

  // Ends the screen. The running load gets an abort signal. Late results are dropped.
  close() {
    if (this.#closed) return
    this.#closed = true
    this.#content = null
    this.#listeners.clear()
    this.#stop?.()
    this.#stop = undefined
    for (const controller of [...this.#loads]) controller.abort()
    this.#loads.clear()
  }

  async open() {
    if (this.#closed) throw new Error('Ekran kapalı')
    await this.#auth.start()
    if (this.#closed) return null
    const reopen = path => typeof this.#auth[REOPEN_PAGE] === 'function'
      ? this.#auth[REOPEN_PAGE](path)
      : this.#auth.login(path === undefined ? undefined : {returnPath: path})
    if (this.#auth.ticket() === undefined && this.#auth.state.status !== 'unavailable') {
      this.clear()
      if (['guest', 'expired'].includes(this.#auth.state.status)) await reopen(this.#path)
      return null
    }
    const wasVisible = this.#content !== null
    try {
      await this.#auth.authorize()
    } catch (error) {
      this.clear()
      if ((wasVisible || this.#auth[IS_STALE_AUTH] === true) && !this.#closed && this.#auth.state.status === 'expired') {
        await reopen(this.#path)
        return null
      }
      throw error
    }
    if (this.#closed) return null
    const ticket = this.#auth.ticket()
    if (ticket === undefined) return null
    const controller = new AbortController()
    this.#loads.add(controller)
    let content
    try {
      content = await this.#load({signal: controller.signal})
    } catch (error) {
      if (this.#closed || controller.signal.aborted) return null
      throw error
    } finally {
      this.#loads.delete(controller)
    }
    if (this.#closed || controller.signal.aborted) return null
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
  recheckSession() { return this.#invoke('authorize', arguments.length) }
  logout() { return this.#invoke('logout', arguments.length) }

  loginHelp(context) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1) throw new TypeError('Geçersiz yardım bağlamı')
    return this.#auth.loginHelp(context)
  }

  get organizationPolicy() {
    if (this.#closed) throw new Error('Görünüm kapalı')
    return this.#auth.organizationPolicy
  }

  maxAge(organization) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1 || hasCredentialField(organization)) {
      throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    }
    return this.#auth.maxAge(organization)
  }

  loginWith(target) {
    if (this.#closed) return Promise.reject(new Error('Görünüm kapalı'))
    if (arguments.length > 1 || hasCredentialField(target) || typeof target !== 'string') {
      return Promise.reject(new TypeError('Arayüz parola veya kimlik bilgisi almaz'))
    }
    return this.#auth.loginWith(target)
  }

  verificationLevel(operation) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    }
    return this.#auth.verificationLevel(operation)
  }

  isVerifiedFor(target) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1 || hasCredentialField(target)) {
      throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    }
    return this.#auth.isVerifiedFor(target)
  }

  verifyIdentity(target) {
    if (this.#closed) return Promise.reject(new Error('Görünüm kapalı'))
    if (arguments.length > 1 || hasCredentialField(target)) {
      return Promise.reject(new TypeError('Arayüz parola veya kimlik bilgisi almaz'))
    }
    return this.#auth.verifyIdentity(target)
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    this.#listeners.clear()
  }
}

// Separates Keycloak step-up identity refresh from application-owned authorization checks.
export class SensitiveActionGuard {
  #auth
  #policy
  #authorizeApp

  constructor(auth, {policy, authorize} = {}) {
    if (!auth || typeof auth.verifyIdentity !== 'function' || typeof auth.verificationLevel !== 'function' ||
        typeof auth.ticket !== 'function' || typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    if (policy !== undefined && !(policy instanceof VerificationPolicy)) {
      throw new TypeError('Geçersiz doğrulama politikası')
    }
    if (authorize !== undefined && typeof authorize !== 'function') {
      throw new TypeError('Geçersiz uygulama yetki denetimi')
    }
    this.#auth = auth
    this.#policy = policy
    this.#authorizeApp = authorize
  }

  levelFor(operation) {
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (operation === undefined) {
      const maxAge = typeof this.#auth.maxAge === 'function' ? this.#auth.maxAge() : undefined
      return maxAge === undefined ? undefined : new VerificationLevel({maxAge})
    }
    return this.#policy ? this.#policy.levelFor(operation) : this.#auth.verificationLevel(operation)
  }

  async verify(...args) {
    return (await this.verifySession(...args)).identity
  }

  async verifySession(operation) {
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const isOrgPolicyTarget = operation === undefined ||
      (isPlainObject(operation) && Object.keys(operation).length === 1 && Object.hasOwn(operation, 'organization'))
    const target = isOrgPolicyTarget
      ? operation
      : (operation instanceof VerificationLevel ? operation : this.levelFor(operation))
    await this.#auth.verifyIdentity(target)
    const identity = this.#auth.identity
    if (!identity) throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    const ticket = this.#auth.ticket()
    if (!this.#auth.isVerifiedFor(target)) {
      throw Object.assign(new Error('Doğrulama düzeyi yetersiz'), {code: 'INSUFFICIENT_VERIFICATION'})
    }
    if (this.#authorizeApp) {
      const allowed = await this.#authorizeApp(identity, operation)
      if (allowed !== true) {
        throw Object.assign(new Error('Bu işlem için uygulama yetkisi yok'), {code: 'FORBIDDEN'})
      }
    }
    if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    if (!this.#auth.isVerifiedFor(target)) {
      throw Object.assign(new Error('Doğrulama süresi doldu'), {code: 'INSUFFICIENT_VERIFICATION'})
    }
    return {identity, ticket}
  }

  async run(operation, action) {
    if (arguments.length === 1 && typeof operation === 'function') {
      return this.run(undefined, operation)
    }
    if (arguments.length > 2 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (typeof action !== 'function') throw new TypeError('Geçersiz işlem eylemi')
    const {identity, ticket} = await this.verifySession(operation)
    if (ticket === undefined || !this.#auth.isCurrent(ticket)) {
      throw new Error('Oturum değişti')
    }
    return action({identity, ticket})
  }
}

// Guards protected application operations when the session store fails or recovers.
// Keeps Keycloak session verification strictly separate from application-owned permissions.
export class SessionStoreGuard {
  #auth
  #authorizeApp
  #store
  #onStore
  #closed = false

  constructor(auth, {authorize, store} = {}) {
    if (!auth || typeof auth.authorize !== 'function' || typeof auth.ticket !== 'function' ||
        typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    if (authorize !== undefined && typeof authorize !== 'function') {
      throw new TypeError('Geçersiz uygulama yetki denetimi')
    }
    if (store !== undefined && store !== false && typeof store?.addEventListener !== 'function') {
      throw new TypeError('Geçersiz oturum deposu kaynağı')
    }
    this.#auth = auth
    this.#authorizeApp = authorize
    if (store) {
      this.#store = store
      this.#onStore = () => {
        if (!this.#closed && this.#auth.state?.status === 'unavailable') {
          this.recheck().catch(() => {})
        }
      }
      for (const type of ['ready', 'up']) store.addEventListener(type, this.#onStore)
    }
  }

  recheck() {
    if (this.#closed) return Promise.reject(new Error('Oturum koruyucusu kapalı'))
    if (arguments.length > 0) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return typeof this.#auth.recheckSession === 'function'
      ? this.#auth.recheckSession()
      : this.#auth.authorize()
  }

  async verify(context) {
    if (this.#closed) throw new Error('Oturum koruyucusu kapalı')
    if (arguments.length > 1 || hasCredentialField(context)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    await this.#auth.authorize()
    if (this.#closed) throw new Error('Oturum koruyucusu kapalı')
    const identity = this.#auth.identity
    const ticket = this.#auth.ticket()
    if (!this.#auth.state?.authenticated || !identity || ticket === undefined) {
      throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    }
    if (this.#authorizeApp) {
      const allowed = await this.#authorizeApp(identity, context)
      if (allowed !== true) {
        throw Object.assign(new Error('Bu işlem için uygulama yetkisi yok'), {code: 'FORBIDDEN'})
      }
    }
    if (this.#closed || !this.#auth.isCurrent(ticket) ||
        this.#auth.identity?.issuer !== identity.issuer ||
        this.#auth.identity?.subject !== identity.subject) {
      throw new Error('Oturum değişti')
    }
    return Object.freeze({identity, ticket})
  }

  async run(action, context) {
    if (this.#closed) throw new Error('Oturum koruyucusu kapalı')
    if (typeof action !== 'function') throw new TypeError('Geçersiz işlem eylemi')
    if (arguments.length > 2 || hasCredentialField(context)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const {identity, ticket} = await this.verify(context)
    if (this.#closed || !this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    const result = await action({identity, ticket})
    if (this.#closed || !this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    return result
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    if (this.#store && this.#onStore) {
      for (const type of ['ready', 'up']) this.#store.removeEventListener?.(type, this.#onStore)
    }
    this.#store = undefined
    this.#onStore = undefined
  }
}
