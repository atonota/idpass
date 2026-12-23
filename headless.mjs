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
  #action = null
  #fetch
  #storage
  #adminRole

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, fetch, storage, adminRole = 'idpass-admin'}) {
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    this.#adminRole = adminRole
    this.#client = client
    this.#returnTo = url.href
    this.#registration = registration
    this.#resetPassword = resetPassword
    this.#navigate = navigate
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
    if (storage !== undefined && !(storage && ['getItem', 'setItem', 'removeItem'].every(key => typeof storage[key] === 'function'))) {
      throw new TypeError('Geçersiz saklama alanı')
    }
    this.#storage = storage ?? (() => { try { return globalThis.sessionStorage } catch { return undefined } })()
    if (locale !== undefined) {
      const lang = typeof locale === 'string' && /^(tr|en)(-[a-z]{2})?$/i.test(locale) ? locale.slice(0,2).toLowerCase() : 'tr'
      this.#locale = lang
    }
    client.onAuthLogout = () => this.#publish('guest')
    client.onAuthRefreshError = () => this.#expire()
    client.onTokenExpired = () => this.#publish('expired')
    // keycloak-js reports the application initiated action result after the redirect back.
    client.onActionUpdate = (status, action) => {
      if (typeof action !== 'string' || !['success', 'cancelled', 'error'].includes(status)) return
      this.#action = Object.freeze({action, status})
    }
  }

  // Result of the last Keycloak account action, for example {action: 'CONFIGURE_TOTP', status: 'cancelled'}.
  get lastAction() { return this.#action }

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

  // Login and app permission are separate checks. An admin token counts only after
  // Keycloak reports both the password and the authenticator app code (RFC 8176 amr).
  // Linking the app runs as a required action and does not add "otp", so that sign-in
  // is refused and the next one must enter the password and a fresh code.
  #secondFactorMet(access) {
    const roles = access.realm_access?.roles
    if (!Array.isArray(roles) || !roles.includes(this.#adminRole)) return true
    const amr = Array.isArray(access.amr) ? access.amr : []
    return amr.includes('pwd') && amr.includes('otp')
  }

  #settle(fallback) {
    if (this.#closed) return
    const identity = this.#verified()
    if (identity && !this.#secondFactorMet(this.#client.tokenParsed)) {
      this.#reauth = true
      this.#identity = null
      try { this.#client.clearToken?.() } catch {}
      this.#publish('rejected')
      return
    }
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
  // Keycloak Account REST API with the current access token. The token never leaves this call.
  async #account(method, path = '') {
    const client = this.#client
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    const url = base + '/realms/' + encodeURIComponent(client.realm) + '/account/credentials' + path
    const response = await this.#fetch(url, {method, headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'}})
    if (!response?.ok) throw new Error('Hesap hizmeti yanıt vermedi')
    return method === 'GET' ? response.json() : undefined
  }

  // Ids of the authenticator app (OTP) links Keycloak holds for this user.
  async #authenticators() {
    const list = await this.#account('GET', '?type=otp')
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
    let result = 'kept'
    await this.#run('completeAuthenticatorChange', async () => {
      await this.#client.updateToken(-1)
      const ids = await this.#authenticators()
      const others = ids.some(id => id !== change.credentialId)
      if (others && ids.includes(change.credentialId)) {
        await this.#account('DELETE', '/' + encodeURIComponent(change.credentialId))
      }
      if (others) result = 'replaced'
      this.#dropChange()
      this.#action = null
    })
    return result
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
    this.#action = null
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired','onActionUpdate']) this.#client[key] = undefined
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
