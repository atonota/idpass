// Keycloak sets the wait after failed sign-ins. The adapter passes it as error.retryAfter
// (seconds) or as a Retry-After header. The text never names the account or the provider error.
export const MAX_WAIT_SECONDS = 86_400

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
export const isCancellation = reason => reason !== null && typeof reason === 'object' && reason.error === 'access_denied'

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

export const AUTH_FAILURE_CODES = new Set([
  'invalid_grant', 'invalid_token', 'session_expired', 'expired_code', 'token_expired',
  'login_required', 'interaction_required', 'consent_required', 'account_selection_required',
  'unauthorized_client', 'invalid_client', 'access_denied', 'user_disabled', 'account_disabled',
])
export const OUTAGE_FAILURE_CODES = new Set([
  'temporarily_unavailable', 'server_error', 'service_unavailable',
  'session_store_unavailable', 'store_unavailable',
])
export const NETWORK_FAILURE_CODES = new Set([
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
export const SESSION_CODES = ['session_expired', 'invalid_grant', 'expired_code', 'token_expired', 'login_required']
export const TEXTS = Object.freeze({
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
export const DIAGNOSTIC_CODES = new Set([
  'temporarily_unavailable', 'invalid_request', 'invalid_client', 'invalid_grant',
  'access_denied', 'server_error', 'login_required', 'interaction_required', 'invalid_scope',
])
export const TRANSACTION_UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i

// Never pass the original error, callback address, headers or server text to the sink.
export function logFailure(sink, reason) {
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
export const TOKEN_ID = /^(?:[a-z]{1,16}:)?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i
export function logSuccess(sink, tokenParsed) {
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

export function errorCode(reason) {
  const code = typeof reason === 'string' ? reason : reason?.error
  return typeof code === 'string' && /^[a-z_]{1,64}$/.test(code) ? code : undefined
}

// Only plain https addresses (or http on localhost) without query, fragment or credentials.
export function registeredAddress(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz dönüş adresi')
  const url = new URL(value)
  if (url.username || url.password || url.hash || url.search ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz dönüş adresi')
  }
  return url.href
}
