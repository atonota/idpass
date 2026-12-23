// The caller owns a dedicated Keycloak adapter. Secrets never enter the view model.
const ALLOWED_PROFILE_FIELDS = Object.freeze(['firstName', 'lastName', 'displayName', 'email'])
const EDITABLE_PROFILE_FIELDS = Object.freeze(['firstName', 'lastName', 'displayName'])
const EDITABLE_PROFILE_SET = new Set(EDITABLE_PROFILE_FIELDS)
const PROFILE_FIELD_SPECS = Object.freeze({
  firstName: Object.freeze({editable: true, required: true, maxLength: 255}),
  lastName: Object.freeze({editable: true, required: true, maxLength: 255}),
  displayName: Object.freeze({editable: true, required: true, maxLength: 511}),
  email: Object.freeze({editable: false, required: true, maxLength: 255}),
})
const PROHIBITED_PERSON_NAME = /[<>/\\";#$%&()*+,:=?@[\]^`{|}~\u0000-\u001f\u007f-\u009f]/
const JWT_LIKE = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/

function normalizeNamePart(value) {
  if (typeof value !== 'string' || PROHIBITED_PERSON_NAME.test(value)) {
    throw new Error('Geçersiz profil adı')
  }
  const normalized = value.trim().replace(/\s+/g, ' ')
  if (!normalized || normalized.length > 255 || JWT_LIKE.test(normalized)) {
    throw new Error('Geçersiz profil adı')
  }
  return normalized
}

function validateUpdateShape(changes) {
  if (!changes || typeof changes !== 'object' || Array.isArray(changes)) {
    throw new Error('Geçersiz profil adı')
  }
  const proto = Object.getPrototypeOf(changes)
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('Geçersiz profil adı')
  }
  for (const key of Reflect.ownKeys(changes)) {
    if (typeof key !== 'string' || !EDITABLE_PROFILE_SET.has(key)) {
      throw new Error('İzinsiz hesap alanı')
    }
  }
  const hasFirst = Object.hasOwn(changes, 'firstName') && changes.firstName !== undefined
  const hasLast = Object.hasOwn(changes, 'lastName') && changes.lastName !== undefined
  const hasDisplay = Object.hasOwn(changes, 'displayName') && changes.displayName !== undefined
  if (!hasFirst && !hasLast && !hasDisplay) {
    throw new Error('Geçersiz profil adı')
  }
  return {hasFirst, hasLast, hasDisplay}
}

function resolveUpdatedNames(changes, {hasFirst, hasLast, hasDisplay}, current) {
  let fullDisplay = null
  if (hasDisplay) {
    if (typeof changes.displayName !== 'string' || PROHIBITED_PERSON_NAME.test(changes.displayName)) {
      throw new Error('Geçersiz profil adı')
    }
    fullDisplay = changes.displayName.trim().replace(/\s+/g, ' ')
    if (!fullDisplay || !fullDisplay.includes(' ')) {
      throw new Error('Geçersiz profil adı')
    }
  }
  if (fullDisplay !== null) {
    let firstName, lastName
    if (hasFirst && hasLast) {
      firstName = normalizeNamePart(changes.firstName)
      lastName = normalizeNamePart(changes.lastName)
    } else if (hasFirst) {
      firstName = normalizeNamePart(changes.firstName)
      if (!fullDisplay.startsWith(firstName + ' ')) throw new Error('Geçersiz profil adı')
      lastName = normalizeNamePart(fullDisplay.slice(firstName.length + 1))
    } else if (hasLast) {
      lastName = normalizeNamePart(changes.lastName)
      if (!fullDisplay.endsWith(' ' + lastName)) throw new Error('Geçersiz profil adı')
      firstName = normalizeNamePart(fullDisplay.slice(0, fullDisplay.length - lastName.length - 1))
    } else {
      const splitAt = fullDisplay.lastIndexOf(' ')
      firstName = normalizeNamePart(fullDisplay.slice(0, splitAt))
      lastName = normalizeNamePart(fullDisplay.slice(splitAt + 1))
    }
    if (`${firstName} ${lastName}` !== fullDisplay) {
      throw new Error('Geçersiz profil adı')
    }
    return {firstName, lastName}
  }
  return {
    firstName: hasFirst ? normalizeNamePart(changes.firstName) : normalizeNamePart(current.firstName),
    lastName: hasLast ? normalizeNamePart(changes.lastName) : normalizeNamePart(current.lastName),
  }
}

function projectAllowedProfile(account) {
  const firstName = normalizeNamePart(account?.firstName)
  const lastName = normalizeNamePart(account?.lastName)
  const email = typeof account?.email === 'string' && !/[\u0000-\u001f\u007f]/.test(account.email)
    ? account.email.trim()
    : ''
  if (!email || email.length > 255 || JWT_LIKE.test(email)) {
    throw new Error('Profil bilgileri alınamadı')
  }
  return Object.freeze({
    firstName,
    lastName,
    displayName: `${firstName} ${lastName}`,
    email,
  })
}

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
  #account
  #session = 0
  #adminRole

  constructor(client, {returnTo, registration = true, resetPassword = true, locale, navigate, fetch, adminRole = 'idpass-admin'}) {
    const url = new URL(returnTo)
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && url.hostname === 'localhost'))) {
      throw new TypeError('Geçersiz dönüş adresi')
    }
    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (fetch !== undefined && typeof fetch !== 'function') {
      throw new TypeError('Geçersiz ağ istemcisi')
    }
    if (typeof adminRole !== 'string' || adminRole === '') throw new TypeError('Geçersiz yönetici rolü')
    this.#adminRole = adminRole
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
    this.#account = new UserProfile(this, new KeycloakAccountGateway(client, {fetch}))
  }

  get state() { return this.#state }

  // Issuer and subject together identify the person. Never part of the view state.
  get identity() { return this.#identity }

  // Permitted account profile snapshot and field metadata, isolated from session tokens and roles.
  get profile() { return this.#account.data }
  get userProfile() { return this.#account }
  get allowedProfileFields() { return this.#account.allowedFields }
  get editableProfileFields() { return this.#account.editableFields }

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
  loadProfile() {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    return this.#account.load()
  }
  updateProfile(changes) {
    if (this.#closed) return Promise.reject(new Error('İstemci kapalı'))
    return this.#account.update(changes)
  }
  close() {
    if (this.#closed) return
    this.#closed = true
    this.#navigate = undefined
    this.#identity = null
    this.#account.close()
    this.#state = Object.freeze({status: 'closed', authenticated: false})
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    for (const key of ['onAuthLogout','onAuthRefreshError','onTokenExpired']) this.#client[key] = undefined
    for (const listener of listeners) listener(this.#state)
  }
}

// Separates Keycloak's Account REST endpoint (/realms/{realm}/account) from the headless profile UI.
export class KeycloakAccountGateway {
  #client
  #fetch

  constructor(client, {fetch} = {}) {
    if (!client || typeof client !== 'object') throw new TypeError('Geçersiz kimlik bağdaştırıcısı')
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    this.#client = client
    this.#fetch = fetch
  }

  #endpoint(identity) {
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        !identity || typeof identity.issuer !== 'string' || typeof identity.subject !== 'string' || !identity.subject) {
      throw new Error('Geçersiz hesap adresi')
    }
    const expectedIssuer = base + '/realms/' + encodeURIComponent(client.realm)
    if (identity.issuer !== expectedIssuer) throw new Error('Geçersiz hesap adresi')
    const url = new URL(expectedIssuer + '/account')
    if (url.username || url.password || url.hash || url.search ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')))) {
      throw new Error('Geçersiz hesap adresi')
    }
    return url.href
  }

  #bearerToken() {
    const token = this.#client.token
    if (!this.#client.authenticated || typeof token !== 'string' || !token.trim()) {
      throw new Error('Giriş gerekli')
    }
    return token
  }

  #request(url, init) {
    if (this.#fetch) return this.#fetch(url, init)
    if (typeof globalThis.fetch === 'function') return globalThis.fetch(url, init)
    throw new Error('Ağ istemcisi bulunamadı')
  }

  async read(identity) {
    const endpoint = this.#endpoint(identity)
    const token = this.#bearerToken()
    let response, body
    try {
      response = await this.#request(endpoint, {
        method: 'GET',
        headers: {Accept: 'application/json', Authorization: `Bearer ${token}`},
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      })
      if (!response?.ok) throw new Error('HTTP')
      body = await response.json()
    } catch {
      throw new Error('Profil bilgileri alınamadı')
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw new Error('Profil bilgileri alınamadı')
    }
    const subject = body.id ?? body.sub
    if (subject !== undefined && subject !== identity.subject) {
      throw new Error('Profil kimliği eşleşmedi')
    }
    return Object.freeze({
      username: typeof body.username === 'string' ? body.username : undefined,
      email: typeof body.email === 'string' ? body.email : undefined,
      firstName: typeof body.firstName === 'string' ? body.firstName : '',
      lastName: typeof body.lastName === 'string' ? body.lastName : '',
    })
  }

  async write(identity, {username, email, firstName, lastName}) {
    const endpoint = this.#endpoint(identity)
    const token = this.#bearerToken()
    const payload = {firstName, lastName}
    if (typeof email === 'string' && email) payload.email = email
    if (typeof username === 'string' && username) payload.username = username
    let response
    try {
      response = await this.#request(endpoint, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
        credentials: 'omit',
        cache: 'no-store',
        redirect: 'error',
      })
    } catch {
      throw new Error('Profil adı güncellenemedi')
    }
    if (!response?.ok) throw new Error('Profil adı güncellenemedi')
  }
}

// Headless user profile model. Exposes only permitted account fields and verifies updates at the provider.
export class UserProfile {
  static get ALLOWED_FIELDS() { return ALLOWED_PROFILE_FIELDS }
  static get EDITABLE_FIELDS() { return EDITABLE_PROFILE_FIELDS }
  static get FIELDS() { return PROFILE_FIELD_SPECS }

  #auth
  #gateway
  #data = null
  #listeners = new Set()
  #pending = null
  #closed = false
  #unsubscribe

  constructor(auth, gateway) {
    if (!(auth instanceof Idpass)) throw new TypeError('Geçersiz kimlik istemcisi')
    if (!gateway || typeof gateway.read !== 'function' || typeof gateway.write !== 'function') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    this.#auth = auth
    this.#gateway = gateway
    this.#unsubscribe = auth.subscribe(state => {
      if (!state.authenticated) this.clear()
    })
  }

  get allowedFields() { return ALLOWED_PROFILE_FIELDS }
  get editableFields() { return EDITABLE_PROFILE_FIELDS }
  get fields() { return PROFILE_FIELD_SPECS }
  get data() { return this.#data }

  subscribe(listener) {
    if (this.#closed) throw new Error('Profil kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz dinleyici')
    this.#listeners.add(listener)
    listener(this.#data)
    return () => this.#listeners.delete(listener)
  }

  #publish(next) {
    if (this.#closed) return
    if (this.#data === next) return
    if (this.#data && next &&
        this.#data.firstName === next.firstName &&
        this.#data.lastName === next.lastName &&
        this.#data.displayName === next.displayName &&
        this.#data.email === next.email) {
      return
    }
    this.#data = next
    for (const listener of [...this.#listeners]) listener(this.#data)
  }

  clear() {
    this.#publish(null)
  }

  #guardSession(ticket, before) {
    if (this.#closed) throw new Error('Profil kapalı')
    const current = this.#auth.identity
    if (!this.#auth.isCurrent(ticket) || !current ||
        current.issuer !== before.issuer || current.subject !== before.subject) {
      this.clear()
      throw new Error('Oturum değişti')
    }
  }

  #serialize(task) {
    if (this.#closed) return Promise.reject(new Error('Profil kapalı'))
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const promise = Promise.resolve().then(task).finally(() => {
      if (this.#pending === promise) this.#pending = null
    })
    this.#pending = promise
    return promise
  }

  async #callProvider(ticket, before, operation) {
    let result
    try {
      result = await operation()
    } catch (error) {
      this.#guardSession(ticket, before)
      throw error
    }
    this.#guardSession(ticket, before)
    return result
  }

  load() {
    return this.#serialize(async () => {
      await this.#auth.authorize()
      if (this.#closed) throw new Error('Profil kapalı')
      const ticket = this.#auth.ticket()
      const before = this.#auth.identity
      if (ticket === undefined || !before) throw new Error('Giriş gerekli')
      const raw = await this.#callProvider(ticket, before, () => this.#gateway.read(before))
      const projected = projectAllowedProfile(raw)
      this.#publish(projected)
      return projected
    })
  }

  update(changes) {
    return this.#serialize(async () => {
      await this.#auth.authorize()
      if (this.#closed) throw new Error('Profil kapalı')
      const shape = validateUpdateShape(changes)
      const ticket = this.#auth.ticket()
      const before = this.#auth.identity
      if (ticket === undefined || !before) throw new Error('Giriş gerekli')

      const current = await this.#callProvider(ticket, before, () => this.#gateway.read(before))
      const {firstName, lastName} = resolveUpdatedNames(changes, shape, current)

      await this.#callProvider(ticket, before, () => this.#gateway.write(before, {
        username: current.username,
        email: current.email,
        firstName,
        lastName,
      }))

      await this.#callProvider(ticket, before, () => this.#auth.authorize())
      const verified = await this.#callProvider(ticket, before, () => this.#gateway.read(before))

      if (verified.firstName !== firstName || verified.lastName !== lastName) {
        throw new Error('Profil adı doğrulanamadı')
      }
      const projected = projectAllowedProfile(verified)
      this.#publish(projected)
      return projected
    })
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    const hadData = this.#data !== null
    this.#data = null
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    if (hadData) {
      for (const listener of listeners) listener(null)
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
