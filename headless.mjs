const ALLOWED_ACTIONS = new Set([
  'start',
  'login',
  'register',
  'resetPassword',
  'refresh',
  'authorize',
  'logout',
  'auth',
])
const ERROR_CODE_PATTERN = /^(?:[a-z][a-z0-9_-]{1,63}|[A-Z][A-Z0-9_-]{1,63})$/
const UUID_PATTERN = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const TRANSACTION_ID_PATTERN = /^[A-Za-z0-9_:-]{1,128}$/
const IDENTIFIER_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/
const OAUTH_CALLBACK_MARKERS = ['state', 'session_state', 'sessionState', 'code_verifier', 'codeVerifier']

function readField(source, key) {
  if (typeof source !== 'object' || source === null) return undefined
  try {
    return source[key]
  } catch {
    return undefined
  }
}

function sanitizeErrorCode(value) {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  if (!ERROR_CODE_PATTERN.test(trimmed) || UUID_PATTERN.test(trimmed)) return undefined
  return trimmed
}

function sanitizeTransactionId(value) {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return TRANSACTION_ID_PATTERN.test(trimmed) ? trimmed : undefined
}

function sanitizeStatus(value) {
  return Number.isInteger(value) && value >= 100 && value <= 599 ? value : undefined
}

function sanitizeIdentifier(value) {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return IDENTIFIER_PATTERN.test(trimmed) ? trimmed : undefined
}

// Strips query strings, fragments, user credentials, and path parameters from addresses.
export function sanitizeUrl(rawUrl) {
  const input = rawUrl instanceof URL ? rawUrl.href : rawUrl
  if (typeof input !== 'string') return undefined
  const trimmed = input.trim()
  if (!trimmed || trimmed.length > 8192) return undefined
  const cleanPath = pathname => pathname.replace(/;[^/]*/g, '')
  if (trimmed.startsWith('/') && !trimmed.startsWith('//')) {
    try {
      const parsed = new URL(trimmed, 'http://localhost')
      const path = cleanPath(parsed.pathname)
      return path.length <= 512 ? path : undefined
    } catch {
      return undefined
    }
  }
  try {
    const parsed = new URL(trimmed)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return undefined
    parsed.username = ''
    parsed.password = ''
    parsed.search = ''
    parsed.hash = ''
    parsed.pathname = cleanPath(parsed.pathname)
    const sanitized = parsed.href
    return sanitized.length <= 512 ? sanitized : undefined
  } catch {
    return undefined
  }
}

function extractErrorCode(source) {
  if (typeof source === 'string') return sanitizeErrorCode(source)
  if (typeof source !== 'object' || source === null) return undefined
  const direct =
    sanitizeErrorCode(readField(source, 'error')) ??
    sanitizeErrorCode(readField(source, 'errorCode')) ??
    sanitizeErrorCode(readField(source, 'error_code'))
  if (direct !== undefined) return direct
  if (OAUTH_CALLBACK_MARKERS.some(marker => readField(source, marker) !== undefined)) return undefined
  return sanitizeErrorCode(readField(source, 'code'))
}

function firstDefined(sources, pick) {
  for (const source of sources) {
    if (source !== undefined && source !== null) {
      const value = pick(source)
      if (value !== undefined) return value
    }
  }
  return undefined
}

// Selects only allowlisted diagnostic fields and strips sensitive query parameters from URLs.
export class ErrorLog {
  static ALLOWED_FIELDS = Object.freeze([
    'action',
    'code',
    'transactionId',
    'status',
    'url',
    'realm',
    'clientId',
  ])

  #entries = []
  #sink
  #maxEntries

  constructor(sink, {maxEntries = 100} = {}) {
    if (sink !== undefined && typeof sink !== 'function') {
      throw new TypeError('Geçersiz hata günlüğü hedefi')
    }
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError('Geçersiz günlük sınırı')
    }
    this.#sink = sink
    this.#maxEntries = maxEntries
  }

  static sanitize(reason, context = {}) {
    const sources = [reason, readField(reason, 'cause'), context?.fallback]
    const selected = {
      action: ALLOWED_ACTIONS.has(context?.action) ? context.action : 'auth',
      code: firstDefined(sources, extractErrorCode) ?? 'unknown_error',
      transactionId: firstDefined(sources, source =>
        sanitizeTransactionId(readField(source, 'transactionId')) ??
        sanitizeTransactionId(readField(source, 'transaction_id')) ??
        sanitizeTransactionId(readField(source, 'requestId')) ??
        sanitizeTransactionId(readField(source, 'request_id')) ??
        sanitizeTransactionId(readField(source, 'correlationId')) ??
        sanitizeTransactionId(readField(source, 'correlation_id')) ??
        sanitizeTransactionId(readField(source, 'traceId')) ??
        sanitizeTransactionId(readField(source, 'trace_id'))
      ),
      status: firstDefined(sources, source =>
        sanitizeStatus(readField(source, 'status')) ??
        sanitizeStatus(readField(source, 'statusCode'))
      ),
      url: firstDefined(sources, source =>
        sanitizeUrl(readField(source, 'url')) ??
        sanitizeUrl(readField(source, 'location')) ??
        sanitizeUrl(readField(source, 'callbackUrl')) ??
        sanitizeUrl(readField(source, 'requestUrl')) ??
        sanitizeUrl(readField(source, 'redirectUri')) ??
        sanitizeUrl(readField(source, 'redirect_uri'))
      ) ?? sanitizeUrl(context?.url),
      realm: sanitizeIdentifier(context?.realm),
      clientId: sanitizeIdentifier(context?.clientId),
    }
    const entry = {}
    for (const field of ErrorLog.ALLOWED_FIELDS) {
      if (selected[field] !== undefined) entry[field] = selected[field]
    }
    return Object.freeze(entry)
  }

  get entries() {
    return Object.freeze([...this.#entries])
  }

  clear() {
    this.#entries.length = 0
  }

  record(reason, context = {}) {
    const entry = ErrorLog.sanitize(reason, context)
    if (this.#entries.length >= this.#maxEntries) this.#entries.shift()
    this.#entries.push(entry)
    this.#sink?.(entry)
    return entry
  }
}

// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.
export class Idpass {
  #client
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', authenticated: false})
  #init
  #pending
  #starting = false
  #closed = false
  #returnTo
  #registration
  #resetPassword
  #locale
  #navigate
  #errorLog
  #lastAuthError
  #reauth = false
  #signedOut = false
  #identity = null
  #session = 0

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, errorLog}) {
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (errorLog !== undefined && !(errorLog instanceof ErrorLog) && typeof errorLog !== 'function') {
      throw new TypeError('Geçersiz hata günlüğü')
    }
    this.#client = client
    this.#returnTo = url.href
    this.#registration = registration
    this.#resetPassword = resetPassword
    this.#navigate = navigate
    this.#errorLog = errorLog instanceof ErrorLog ? errorLog : new ErrorLog(errorLog)
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    client.onAuthError = reason => {
      if (this.#closed) return
      if (this.#starting || this.#pending) this.#lastAuthError = reason
      else this.#recordError('auth', reason)
    }
    client.onAuthLogout = () => this.#publish('guest')
    client.onAuthRefreshError = reason => {
      if (!this.#closed && reason !== undefined) {
        if (this.#starting || this.#pending) this.#lastAuthError = reason
        else this.#recordError('refresh', reason)
      }
      this.#expire()
    }
    client.onTokenExpired = () => this.#publish('expired')
  }

  get state() { return this.#state }

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return this.#identity }

  // Sanitized operational error log. Never part of the view state.
  get errorLog() { return this.#errorLog }

  #recordError(action, reason, {fallback, url} = {}) {
    if (this.#closed) return
    try {
      this.#errorLog.record(reason, {
        action,
        fallback,
        url,
        realm: this.#client?.realm,
        clientId: this.#client?.clientId,
      })
    } catch {}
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

  #settle(fallback) {
    if (this.#closed) return
    const identity = this.#verified()
    if (identity && this.#client.tokenParsed.email_verified !== true) {
      this.#publish('unverified')
      return
    }
    if (identity) {
      if (this.#identity && (this.#identity.issuer !== identity.issuer || this.#identity.subject !== identity.subject)) {
        this.#publish('guest')
      }
      this.#identity = identity
      this.#publish('authenticated')
      return
    }
    const claimed = this.#client.authenticated
    this.#identity = null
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
    if (status !== 'authenticated') this.#identity = null

    if (status !== 'authenticated') this.#session++
    this.#state = Object.freeze({status, authenticated: status === 'authenticated'})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  start() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    this.#init ??= Promise.resolve().then(async () => {
      if (this.#closed) return false
      this.#starting = true
      try {
        return await this.#client.init({flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo})
      } finally {
        this.#starting = false
      }
    }).then(() => {
      if (this.#lastAuthError !== undefined) {
        const pendingError = this.#lastAuthError
        this.#lastAuthError = undefined
        this.#recordError('start', pendingError)
      }
      this.#settle('guest')
      return this.state
    }).catch(error => {
      const fallback = this.#lastAuthError
      this.#lastAuthError = undefined
      this.#recordError('start', error, {fallback})
      this.#publish('error')
      throw new Error('Kimlik hizmeti başlatılamadı')
    })
    return this.#init.then(() => this.state)
  }

  // Keycloak ended the session, for example after the idle limit. Only a new login may continue.
  #expire() {
    this.#reauth = true
    this.#publish('expired')
  }

  #run(action, call) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending) {
      if (this.#pending.action === action) return this.#pending.promise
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
        if (this.#lastAuthError !== undefined) {
          const pendingError = this.#lastAuthError
          this.#lastAuthError = undefined
          this.#recordError(action, pendingError)
        }
        if (renewal ? generation === this.#session : this.state.status === action) {
          if (action === 'logout') this.#publish('guest')
          else {
            this.#settle('guest')
            if (action === 'login' && this.state.authenticated) this.#signedOut = false
          }
        }
        return this.state
      } catch (error) {
        const fallback = this.#lastAuthError
        this.#lastAuthError = undefined
        if (this.#pending?.promise !== promise || this.#closed) throw new Error('Oturum değişti')
        this.#recordError(action, error, {fallback})
        if (action === 'refresh' || action === 'authorize') {
          this.#client.clearToken?.()
          this.#expire()
          throw new Error('Yeniden giriş gerekli')
        }
        this.#publish('error')
        throw new Error('Kimlik işlemi tamamlanamadı')
      }
    }).finally(() => {
      if (this.#pending?.promise === promise) this.#pending = undefined
    })
    this.#pending = {action, promise}
    return promise
  }

  #baseOptions() {
    return this.#locale ? {redirectUri: this.#returnTo, locale:this.#locale} : {redirectUri: this.#returnTo}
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

  login() {
    return this.#run('login', async () => {
      await this.#client.login(this.#entryOptions())
      if (this.#client.authenticated) this.#reauth = false
    })
  }
  register() {
    if (!this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    return this.#run('register', () => this.#client.register(this.#entryOptions()))
  }
  resetPassword() {
    if (!this.#resetPassword) return Promise.reject(new Error('Parola sıfırlama kapalı'))
    return this.#run('resetPassword', async () => {
      const options = this.#baseOptions()
      if (typeof this.#client.resetPassword === 'function') {
        await this.#client.resetPassword(options)
        return
      }
      if (typeof this.#client.createLoginUrl !== 'function') {
        throw new Error('Parola sıfırlama desteklenmiyor')
      }
      let attemptedUrl
      try {
        const loginUrl = await this.#client.createLoginUrl(options)
        attemptedUrl = loginUrl
        const target = this.#forgotCredentialsUrl(loginUrl)
        attemptedUrl = target
        if (this.#closed) return
        const navigate = this.#navigate ?? (typeof globalThis.location?.assign === 'function'
          ? url => globalThis.location.assign(url)
          : undefined)
        if (!navigate) throw new Error('Yönlendirici bulunamadı')
        await navigate(target)
      } catch (error) {
        throw readField(error, 'url') === undefined && attemptedUrl !== undefined
          ? {cause: error, url: attemptedUrl}
          : error
      }
    })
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

  // Ends only this device's Keycloak session via the registered post-logout address.
  logout() {
    this.#signedOut = true
    if (!this.#closed && this.#pending?.action !== 'logout') this.#publish('logout')
    return this.#run('logout', async () => {
      this.#session++
      try {
        await this.#client.logout({redirectUri: this.#returnTo})
      } finally {
        this.#client.clearToken?.()
      }
    })
  }

  // Opaque marker for the current sign-in. It changes when the session ends.
  ticket() { return this.state.authenticated ? this.#session : undefined }
  isCurrent(ticket) { return ticket !== undefined && this.ticket() === ticket }
  close() {
    if (this.#closed) return
    this.#closed = true
    this.#navigate = undefined
    this.#identity = null
    this.#lastAuthError = undefined
    this.#state = Object.freeze({status: 'closed', authenticated: false})
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired','onAuthError']) this.#client[key] = undefined
    for (const listener of listeners) listener(this.#state)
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
