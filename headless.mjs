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

// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.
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
  #session = 0

  constructor(client, options) {
    const {returnTo, registration = true, resetPassword = true, locale, navigate, theme, tokens} = options ?? {}
    if (theme !== undefined || tokens !== undefined) {
      throw new TypeError('Tema yapılandırması durumdan ayrı verilmelidir')
    }
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    this.#client = client
    this.#returnTo = url.href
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
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    client.onAuthLogout = () => this.#publish('guest')
    client.onAuthRefreshError = () => this.#expire()
    client.onTokenExpired = () => this.#publish('expired')
  }

  get state() { return this.#state }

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

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return this.#identity }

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
    this.#init ??= Promise.resolve().then(() => {
      if (this.#closed) return false
      return this.#client.init({flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo})
    }).then(() => {
      this.#settle('guest')
      return this.state
    }).catch(() => {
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
        if (renewal ? generation === this.#session : this.state.status === action) {
          if (action === 'logout') this.#publish('guest')
          else {
            this.#settle('guest')
            if (action === 'login' && this.state.authenticated) this.#signedOut = false
          }
        }
        return this.state
      } catch {
        if (this.#pending?.promise !== promise || this.#closed) throw new Error('Oturum değişti')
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
      const target = this.#forgotCredentialsUrl(await this.#client.createLoginUrl(options))
      if (this.#closed) return
      const navigate = this.#navigate ?? (typeof globalThis.location?.assign === 'function'
        ? url => globalThis.location.assign(url)
        : undefined)
      if (!navigate) throw new Error('Yönlendirici bulunamadı')
      await navigate(target)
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
    this.#state = Object.freeze({status: 'closed', authenticated: false})
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired']) this.#client[key] = undefined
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
