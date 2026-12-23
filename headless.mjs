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

// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.

// Live owner of each adapter. Two live applications must never share one adapter's session.
const owners = new WeakMap()
const HOOKS = ['onAuthError', 'onAuthLogout', 'onAuthRefreshError', 'onTokenExpired']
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
  #hooks
  #messages
  #errorCode
  #identityProviders

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, identityProviders}) {
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (identityProviders !== undefined && typeof identityProviders !== 'function') {
      throw new TypeError('Geçersiz sağlayıcı kaynağı')
    }
    // A new application on the same adapter, for example after a reopen, replaces the old one.
    owners.get(client)?.close()
    this.#client = client
    this.#identityProviders = identityProviders
    this.#returnTo = url.href
    this.#registration = registration
    this.#resetPassword = resetPassword
    this.#navigate = navigate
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
  }

  get state() { return this.#state }

  // Text for the current failure in the user's language, or null when nothing failed.
  get notice() {
    if (this.#state.status === 'expired') return this.#messages.describe('session_expired')
    if (this.#state.status === 'error') return this.#messages.describe(this.#errorCode)
    return null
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
    if (status !== 'error') this.#errorCode = undefined

    if (status !== 'authenticated') this.#session++
    this.#state = Object.freeze({status, authenticated: status === 'authenticated'})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  start() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    this.#init ??= Promise.resolve().then(() => {
      if (this.#closed) return false
      return initOnce(this.#client, {flow: 'standard', pkceMethod: 'S256', redirectUri: this.#returnTo})
    }).then(() => {
      this.#settle('guest')
      return this.state
    }).catch(reason => {
      this.#fail(reason)
      throw new Error('Kimlik hizmeti başlatılamadı')
    })
    return this.#init.then(() => this.state)
  }

  #fail(reason) {
    this.#errorCode = errorCode(reason) ?? this.#errorCode
    this.#publish('error')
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

  // Fails before any state change when neither the adapter nor the host can redirect.
  #redirect(method) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    if (typeof this.#client[method] === 'function') return null
    if (method === 'resetPassword' && this.#navigate && typeof this.#client.createLoginUrl === 'function') return null
    return Promise.reject(new RedirectUnavailable())
  }

  login() {
    const missing = this.#redirect('login')
    if (missing) return missing
    return this.#run('login', async () => {
      await this.#client.login(this.#entryOptions())
      if (this.#client.authenticated) this.#reauth = false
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

  register() {
    if (!this.#registration) return Promise.reject(new Error('Kayıt kapalı'))
    const missing = this.#redirect('register')
    if (missing) return missing
    return this.#run('register', () => this.#client.register(this.#entryOptions()))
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
    // Release only this instance's callbacks. A later owner of the adapter keeps its own.
    for (const key of HOOKS) if (this.#client[key] === this.#hooks[key]) this.#client[key] = undefined
    if (owners.get(this.#client) === this) owners.delete(this.#client)
    this.#errorCode = undefined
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
