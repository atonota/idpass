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

  // Keycloak writes email_verified into the token. Until it is true the app stays closed.
  #session(fallback) {
    if (!this.#client.authenticated) return fallback
    return this.#client.tokenParsed?.email_verified === true ? 'authenticated' : 'unverified'
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('İstemci kapalı')
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status) {
    if (this.#closed) return
    this.#state = Object.freeze({status, authenticated: status === 'authenticated'})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  start() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    this.#init ??= Promise.resolve().then(() => {
      if (this.#closed) return false
      return this.#client.init({flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo})
    }).then(active => {
      this.#publish(active ? this.#session('guest') : 'guest')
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
          this.#publish(action === 'logout' ? 'guest' : this.#session('guest'))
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
    this.#state = Object.freeze({status: 'closed', authenticated: false})
    this.#listeners.clear()
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired']) this.#client[key] = undefined
  }
}
