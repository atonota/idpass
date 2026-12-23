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
  #fetch
  #storage

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, fetch, storage}) {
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

  // Credentials Keycloak holds for this user, as {id, type, removable}. Secrets are not part of the response.
  async #credentials() {
    const list = await this.#account('GET')
    if (!Array.isArray(list)) throw new Error('Hesap hizmeti yanıt vermedi')
    return list.flatMap(item => {
      if (!item || typeof item.type !== 'string') return []
      const metas = Array.isArray(item.userCredentialMetadatas) ? item.userCredentialMetadatas : []
      return metas.map(meta => meta?.credential)
        .filter(credential => credential && typeof credential.id === 'string' && credential.id !== '')
        .map(credential => ({id: credential.id, type: credential.type ?? item.type, removable: item.removeable !== false}))
    })
  }

  // A passkey may go only when another credential can still sign the user in on its own.
  static #signIn = new Set(['password', 'webauthn-passwordless'])

  #checkRemoval(credentials, credentialId) {
    const target = credentials.find(credential => credential.id === credentialId)
    if (!target || target.type !== 'webauthn-passwordless') throw new Error('Geçiş anahtarı bulunamadı')
    if (!target.removable) throw new Error('Geçiş anahtarı silinemez')
    if (!credentials.some(credential => credential.id !== credentialId && Idpass.#signIn.has(credential.type))) {
      throw new Error('Son giriş yolu silinemez')
    }
  }

  static #removalKey = 'idpass:passkey-removal'
  static #reauthWindow = 300

  #readRemoval() {
    try {
      const value = JSON.parse(this.#storage?.getItem(Idpass.#removalKey) ?? 'null')
      return value && typeof value.credentialId === 'string' && Number.isFinite(value.since) ? value : null
    } catch { return null }
  }

  #dropRemoval() { try { this.#storage?.removeItem(Idpass.#removalKey) } catch {} }

  // Step 1 of removing a lost passkey. Keycloak asks the user to sign in again (prompt=login, max_age=0).
  // Nothing is deleted before that new sign-in. The last sign-in method is never offered for removal.
  removePasskey(credentialId) {
    if (!this.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    if (typeof credentialId !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(credentialId)) {
      return Promise.reject(new TypeError('Geçersiz geçiş anahtarı'))
    }
    if (!this.#storage) return Promise.reject(new Error('Saklama alanı bulunamadı'))
    let refused = null
    return this.#run('removePasskey', async () => {
      await this.#client.updateToken(-1)
      const identity = this.#verified()
      if (!identity) throw new Error('Giriş gerekli')
      try {
        this.#checkRemoval(await this.#credentials(), credentialId)
      } catch (error) {
        // A refused removal keeps the session open. Only the reason reaches the caller.
        refused = error
        return
      }
      if (this.#closed) return
      const since = Math.floor(Date.now() / 1000)
      this.#storage.setItem(Idpass.#removalKey, JSON.stringify({...identity, credentialId, since}))
      try {
        await this.#client.login({...this.#baseOptions(), prompt: 'login', maxAge: 0})
      } catch (error) {
        this.#dropRemoval()
        throw error
      }
    }).then(state => {
      if (refused) throw new Error(refused.message)
      return state
    })
  }

  // Step 2, after the redirect back. Deletes only the chosen passkey and only after a fresh sign-in.
  // Resolves to 'removed', 'kept' (no fresh sign-in, nothing deleted), 'last' (only sign-in method left)
  // or 'none' (no removal was started).
  async completePasskeyRemoval() {
    await this.start()
    const removal = this.#readRemoval()
    if (!removal) return 'none'
    this.#dropRemoval()
    const identity = this.state.authenticated ? this.#identity : null
    const fresh = () => {
      const authTime = this.#client.tokenParsed?.auth_time
      const now = Date.now() / 1000
      return Number.isFinite(authTime) && authTime >= removal.since && now - authTime <= Idpass.#reauthWindow
    }
    if (!identity || identity.issuer !== removal.issuer || identity.subject !== removal.subject || !fresh()) return 'kept'
    let result = 'kept'
    await this.#run('completePasskeyRemoval', async () => {
      const before = await this.#credentials()
      if (!before.some(credential => credential.id === removal.credentialId)) {
        result = 'removed'
        return
      }
      try {
        this.#checkRemoval(before, removal.credentialId)
      } catch (error) {
        if (error.message === 'Son giriş yolu silinemez') { result = 'last'; return }
        throw error
      }
      if (!fresh()) return
      await this.#account('DELETE', '/' + encodeURIComponent(removal.credentialId))
      const after = await this.#credentials()
      if (after.some(credential => credential.id === removal.credentialId)) throw new Error('Geçiş anahtarı silinemedi')
      result = 'removed'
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
