// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.
export class Idpass {
  #client
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', authenticated: false})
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
  #screens
  #storage
  #route

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, screens = [], storage, route}) {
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
    if (!Array.isArray(screens) || (route !== undefined && typeof route !== 'function')) {
      throw new TypeError('Geçersiz ekran listesi')
    }
    this.#screens = new Set(screens.map(screen => {
      const path = this.#inApp(screen)
      if (path === null) throw new TypeError('Geçersiz ekran listesi')
      return path
    }))
    this.#storage = storage === undefined ? defaultStorage() : storage
    this.#route = route
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    client.onAuthLogout = () => this.#publish('guest')
    client.onAuthRefreshError = () => this.#expire()
    client.onTokenExpired = () => this.#publish('expired')
  }

  get state() { return this.#state }

  // Only a same-origin absolute path is in-app. "//host", "\\host" and full addresses are not.
  #inApp(path) {
    if (typeof path !== 'string' || !/^\/(?![/\\])/.test(path) || /[\\\u0000-\u001f\u007f]/.test(path)) return null
    const base = new URL(this.#returnTo)
    const url = new URL(path, base)
    if (url.origin !== base.origin || url.username || url.password) return null
    return url.pathname
  }

  #startPath() { return new URL(this.#returnTo).pathname }

  #returnKey() { return 'idpass:return:' + this.#returnTo }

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
    const location = globalThis.location
    if (typeof location?.replace !== 'function') return
    const url = new URL(path, this.#returnTo)
    if (location.href !== url.href) location.replace(url.href)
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
      this.#resume()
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

  // returnPath: the in-app screen to open after sign-in. Unlisted or outside paths open the start screen.
  login({returnPath} = {}) {
    return this.#run('login', async () => {
      this.#remember(returnPath)
      await this.#client.login(this.#entryOptions())
      if (this.#client.authenticated) this.#reauth = false
    }).then(state => {
      if (state.authenticated) this.#resume()
      return this.state
    })
  }
  register({returnPath} = {}) {
    if (!this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    return this.#run('register', async () => {
      this.#remember(returnPath)
      await this.#client.register(this.#entryOptions())
    }).then(state => {
      if (state.authenticated) this.#resume()
      return this.state
    })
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

const RETURN_TTL = 30 * 60 * 1000

function defaultStorage() {
  try { return globalThis.sessionStorage ?? null } catch { return null }
}

// Holds a protected page's content only while the session that loaded it is live.
export class ProtectedPage {
  #auth
  #load
  #content = null
  #listeners = new Set()
  #path

  // path: this page's in-app address. After sign-in the user returns here if the client lists it.
  constructor(auth, load, {path} = {}) {
    this.#auth = auth
    this.#load = load
    this.#path = path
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
      if (['guest', 'expired'].includes(this.#auth.state.status)) await this.#auth.login(this.#path === undefined ? undefined : {returnPath: this.#path})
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
