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
  #locale
  #identity = null

  constructor(client, {returnTo, registration = true, locale}) {
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    this.#client = client
    this.#returnTo = url.href
    this.#registration = registration
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    client.onAuthLogout = () => this.#publish('guest')
    client.onAuthRefreshError = () => this.#publish('expired')
    client.onTokenExpired = () => this.#publish('expired')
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
    if (!base || typeof client.realm !== 'string' || typeof client.clientId !== 'string') return null
    const issuer = base + '/realms/' + encodeURIComponent(client.realm)
    const now = Date.now() / 1000
    const fresh = token => token && typeof token === 'object' && token.iss === issuer &&
      typeof token.sub === 'string' && token.sub !== '' && typeof token.exp === 'number' && token.exp > now
    if (!fresh(access) || access.azp !== client.clientId) return null
    if (id !== undefined) {
      const audience = Array.isArray(id.aud) ? id.aud : [id.aud]
      if (!fresh(id) || id.sub !== access.sub || !audience.includes(client.clientId)) return null
    }
    return Object.freeze({issuer, subject: access.sub})
  }

  #settle(fallback) {
    const identity = this.#verified()
    if (identity) {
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
    return this.#init
  }

  #run(action, call) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (this.#pending) {
      if (this.#pending.action === action) return this.#pending.promise
      return Promise.reject(new Error('Başka işlem sürüyor'))
    }
    const promise = this.start().then(async () => {
      if (this.#closed) return this.state
      this.#publish(action)
      if (this.#closed) return this.state
      try {
        await call()
        if (this.state.status === action) {
          if (action === 'logout') this.#publish('guest')
          else this.#settle('guest')
        }
        return this.state
      } catch {
        this.#publish('error')
        throw new Error('Kimlik işlemi tamamlanamadı')
      }
    }).finally(() => { this.#pending = undefined })
    this.#pending = {action, promise}
    return promise
  }

  #entryOptions() {
    return this.#locale ? {redirectUri: this.#returnTo, locale:this.#locale} : {redirectUri: this.#returnTo}
  }

  login() { return this.#run('login', () => this.#client.login(this.#entryOptions())) }
  register() {
    if (!this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    return this.#run('register', () => this.#client.register(this.#entryOptions()))
  }
  logout() { return this.#run('logout', () => this.#client.logout({redirectUri: this.#returnTo})) }
  refresh() { return this.#run('refresh', () => this.#client.updateToken(30)) }
  close() {
    this.#closed = true
    this.#identity = null
    this.#state = Object.freeze({status: 'closed', authenticated: false})
    this.#listeners.clear()
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired']) this.#client[key] = undefined
  }
}
