// Canonical headless authentication states. Snapshots stay plain frozen objects without secrets.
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

// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.
export class Idpass {
  static State = AuthState

  #client
  #listeners = new Set()
  #state = AuthState.IDLE
  #init
  #pending
  #closed = false
  #returnTo
  #registration
  #resetPassword
  #locale
  #navigate
  #reauth = false
  #signedOut = false
  #identity = null
  #session = 0

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate}) {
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
    this.#registration = registration
    this.#resetPassword = resetPassword
    this.#navigate = navigate
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    client.onAuthLogout = () => this.#publish(AuthState.GUEST.status)
    client.onAuthRefreshError = () => this.#expire()
    client.onTokenExpired = () => this.#publish(AuthState.EXPIRED.status)
  }

  get state() { return this.#state }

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
      this.#publish(AuthState.UNVERIFIED.status)
      return
    }
    if (identity) {
      if (this.#identity && (this.#identity.issuer !== identity.issuer || this.#identity.subject !== identity.subject)) {
        this.#publish(AuthState.GUEST.status)
      }
      this.#identity = identity
      this.#publish(AuthState.AUTHENTICATED.status)
      return
    }
    const claimed = this.#client.authenticated
    this.#identity = null
    if (claimed) {
      try { this.#client.clearToken?.() } catch {}
    }
    this.#publish(claimed ? AuthState.REJECTED.status : fallback)
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('İstemci kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz abone')
    const subscription = {listener}
    this.#listeners.add(subscription)
    listener(this.#state)
    return () => this.#listeners.delete(subscription)
  }

  #publish(status) {
    if (this.#closed) return
    const next = AuthState.of(status)
    if (!next.authenticated) {
      this.#identity = null
      this.#session++
    }
    if (!AuthState.changed(this.#state, next)) return
    this.#state = next
    for (const subscription of [...this.#listeners]) {
      if (this.#listeners.has(subscription) && this.#state === next) {
        subscription.listener(next)
      }
    }
  }

  start() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    this.#init ??= Promise.resolve().then(() => {
      if (this.#closed) return false
      return this.#client.init({flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo})
    }).then(() => {
      if (this.#pending?.action !== AuthState.LOGOUT.status) this.#settle(AuthState.GUEST.status)
      return this.state
    }).catch(() => {
      this.#publish(AuthState.ERROR.status)
      throw new Error('Kimlik hizmeti başlatılamadı')
    })
    return this.#init.then(() => this.state)
  }

  // Keycloak ended the session, for example after the idle limit. Only a new login may continue.
  #expire() {
    this.#reauth = true
    this.#publish(AuthState.EXPIRED.status)
  }

  #run(action, call) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending) {
      if (this.#pending.action === action) return this.#pending.promise
      if (action !== AuthState.LOGOUT.status) return Promise.reject(new Error('Başka işlem sürüyor'))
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
          if (action === AuthState.LOGOUT.status) this.#publish(AuthState.GUEST.status)
          else {
            this.#settle(AuthState.GUEST.status)
            if (action === AuthState.LOGIN.status && this.state.authenticated) this.#signedOut = false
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
        this.#publish(AuthState.ERROR.status)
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
    return this.#run(AuthState.LOGIN.status, async () => {
      await this.#client.login(this.#entryOptions())
      if (this.#client.authenticated) this.#reauth = false
    })
  }
  register() {
    if (!this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    return this.#run(AuthState.REGISTER.status, () => this.#client.register(this.#entryOptions()))
  }
  resetPassword() {
    if (!this.#resetPassword) return Promise.reject(new Error('Parola sıfırlama kapalı'))
    return this.#run(AuthState.RESET_PASSWORD.status, async () => {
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
    if (!this.#reauth && (!this.#client.authenticated || this.state.status === AuthState.UNVERIFIED.status || this.state.status === AuthState.REJECTED.status)) return Promise.reject(new Error('Giriş gerekli'))
    return this.#renew('authorize', -1).then(state => {
      if (!state.authenticated || !this.state.authenticated) throw new Error('Giriş gerekli')
      return this.state
    })
  }

  // Ends only this device's Keycloak session via the registered post-logout address.
  logout() {
    this.#signedOut = true
    if (!this.#closed && this.#pending?.action !== AuthState.LOGOUT.status) this.#publish(AuthState.LOGOUT.status)
    return this.#run(AuthState.LOGOUT.status, async () => {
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
    this.#session++
    const next = AuthState.CLOSED
    const changed = AuthState.changed(this.#state, next)
    this.#state = next
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired']) this.#client[key] = undefined
    try {
      if (changed) {
        for (const subscription of [...this.#listeners]) {
          if (this.#listeners.has(subscription)) subscription.listener(next)
        }
      }
    } finally {
      this.#listeners.clear()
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
    if (typeof listener !== 'function') throw new TypeError('Geçersiz abone')
    const subscription = {listener}
    this.#listeners.add(subscription)
    listener(this.#content)
    return () => this.#listeners.delete(subscription)
  }

  clear() {
    if (this.#content === null) return
    this.#content = null
    for (const subscription of [...this.#listeners]) {
      if (this.#listeners.has(subscription) && this.#content === null) subscription.listener(null)
    }
  }

  async open() {
    await this.#auth.start()
    if (this.#auth.ticket() === undefined) {
      this.clear()
      if ([AuthState.GUEST.status, AuthState.EXPIRED.status].includes(this.#auth.state.status)) await this.#auth.login()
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
    if (Object.is(this.#content, content)) return content
    this.#content = content
    for (const subscription of [...this.#listeners]) {
      if (this.#listeners.has(subscription) && Object.is(this.#content, content)) subscription.listener(content)
    }
    return content
  }
}
