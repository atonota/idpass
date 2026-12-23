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
  #disclosure

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, scopes}) {
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    this.#disclosure = new Disclosure(scopes)
    this.#client = client
    this.#returnTo = url.href
    this.#registration = registration
    this.#resetPassword = resetPassword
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

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return this.#identity }

  // What the app asks for, split into required and optional fields with their purpose.
  disclosure() { return this.#disclosure.describe(this.#locale) }

  // The data the app may use now. An unverified email is never included.
  sharedData() {
    if (!this.state.authenticated) return null
    const id = this.#client.idTokenParsed
    return this.#disclosure.share(id && typeof id === 'object' ? {...this.#client.tokenParsed, ...id} : this.#client.tokenParsed)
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
    if (identity && this.#client.tokenParsed.email_verified !== true && !this.#disclosure.emailOptional) {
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
