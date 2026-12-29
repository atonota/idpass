import {IS_STALE_AUTH, REOPEN_PAGE} from './headless-idpass-state.mjs'
import {Idpass} from './headless-idpass.mjs'
import {VerificationLevel, VerificationPolicy, hasCredentialField} from './headless-policy.mjs'
import {parseProfilePermissions, projectProfile, sameProfileView, verifiedProfiles} from './headless-profile-rules.mjs'
import {ThemeCatalog, ThemeConfig, isPlainObject} from './headless-theme.mjs'

// Projects only permitted display fields onto the screen, separate from session state and tokens.
export class ProfileSummary {
  #auth
  #allow
  #view = null
  #listeners = new Set()
  #unsubscribe
  #closed = false

  constructor(auth, permissions = {}) {
    if (!(auth instanceof Idpass)) throw new TypeError('Geçersiz kimlik istemcisi')
    this.#auth = auth
    this.#allow = parseProfilePermissions(permissions)
    this.#unsubscribe = auth.subscribe(state => {
      if (this.#closed) return
      this.#sync(state.authenticated ? verifiedProfiles.get(this.#auth) ?? null : null)
    })
  }

  get permissions() { return this.#allow }

  get view() { return this.#view }

  #sync(claims) {
    const next = projectProfile(claims, this.#allow)
    if (sameProfileView(this.#view, next)) return
    this.#view = next
    for (const listener of [...this.#listeners]) listener(this.#view)
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('Profil özeti kapalı')
    this.#listeners.add(listener)
    listener(this.#view)
    return () => this.#listeners.delete(listener)
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    const hadView = this.#view !== null
    this.#view = null
    const listeners = [...this.#listeners]
    this.#listeners.clear()
    if (hadView) {
      for (const listener of listeners) listener(null)
    }
  }
}

// Holds a protected page's content only while the session that loaded it is live.
// The page is one screen: close() stops its running load and no later result reaches it.
export class ProtectedPage {
  #auth
  #load
  #content = null
  #listeners = new Set()
  #path
  #closed = false
  #stop
  #loads = new Set()

  // path: this page's in-app address. After sign-in the user returns here if the client lists it.
  constructor(auth, load, {path} = {}) {
    this.#auth = auth
    this.#load = load
    this.#path = path
    this.#stop = auth.subscribe(state => { if (!state.authenticated) this.clear() })
  }

  get content() { return this.#content }
  get closed() { return this.#closed }

  subscribe(listener) {
    if (this.#closed) throw new Error('Ekran kapalı')
    this.#listeners.add(listener)
    listener(this.#content)
    return () => this.#listeners.delete(listener)
  }

  clear() {
    if (this.#closed || this.#content === null) return
    this.#content = null
    for (const listener of [...this.#listeners]) listener(null)
  }

  // Ends the screen. The running load gets an abort signal. Late results are dropped.
  close() {
    if (this.#closed) return
    this.#closed = true
    this.#content = null
    this.#listeners.clear()
    this.#stop?.()
    this.#stop = undefined
    for (const controller of [...this.#loads]) controller.abort()
    this.#loads.clear()
  }

  async open() {
    if (this.#closed) throw new Error('Ekran kapalı')
    await this.#auth.start()
    if (this.#closed) return null
    const reopen = path => typeof this.#auth[REOPEN_PAGE] === 'function'
      ? this.#auth[REOPEN_PAGE](path)
      : this.#auth.login(path === undefined ? undefined : {returnPath: path})
    if (this.#auth.ticket() === undefined && this.#auth.state.status !== 'unavailable') {
      this.clear()
      if (['guest', 'expired'].includes(this.#auth.state.status)) await reopen(this.#path)
      return null
    }
    const wasVisible = this.#content !== null
    try {
      await this.#auth.authorize()
    } catch (error) {
      this.clear()
      if ((wasVisible || this.#auth[IS_STALE_AUTH] === true) && !this.#closed && this.#auth.state.status === 'expired') {
        await reopen(this.#path)
        return null
      }
      throw error
    }
    if (this.#closed) return null
    const ticket = this.#auth.ticket()
    if (ticket === undefined) return null
    const controller = new AbortController()
    this.#loads.add(controller)
    let content
    try {
      content = await this.#load({signal: controller.signal})
    } catch (error) {
      if (this.#closed || controller.signal.aborted) return null
      throw error
    } finally {
      this.#loads.delete(controller)
    }
    if (this.#closed || controller.signal.aborted) return null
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
  recheckSession() { return this.#invoke('authorize', arguments.length) }
  logout() { return this.#invoke('logout', arguments.length) }

  loginHelp(context) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1) throw new TypeError('Geçersiz yardım bağlamı')
    return this.#auth.loginHelp(context)
  }

  get organizationPolicy() {
    if (this.#closed) throw new Error('Görünüm kapalı')
    return this.#auth.organizationPolicy
  }

  maxAge(organization) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1 || hasCredentialField(organization)) {
      throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    }
    return this.#auth.maxAge(organization)
  }

  loginWith(target) {
    if (this.#closed) return Promise.reject(new Error('Görünüm kapalı'))
    if (arguments.length > 1 || hasCredentialField(target) || typeof target !== 'string') {
      return Promise.reject(new TypeError('Arayüz parola veya kimlik bilgisi almaz'))
    }
    return this.#auth.loginWith(target)
  }

  verificationLevel(operation) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    }
    return this.#auth.verificationLevel(operation)
  }

  isVerifiedFor(target) {
    if (this.#closed) throw new Error('Görünüm kapalı')
    if (arguments.length > 1 || hasCredentialField(target)) {
      throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    }
    return this.#auth.isVerifiedFor(target)
  }

  verifyIdentity(target) {
    if (this.#closed) return Promise.reject(new Error('Görünüm kapalı'))
    if (arguments.length > 1 || hasCredentialField(target)) {
      return Promise.reject(new TypeError('Arayüz parola veya kimlik bilgisi almaz'))
    }
    return this.#auth.verifyIdentity(target)
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#unsubscribe?.()
    this.#unsubscribe = undefined
    this.#listeners.clear()
  }
}

// Separates Keycloak step-up identity refresh from application-owned authorization checks.
export class SensitiveActionGuard {
  #auth
  #policy
  #authorizeApp

  constructor(auth, {policy, authorize} = {}) {
    if (!auth || typeof auth.verifyIdentity !== 'function' || typeof auth.verificationLevel !== 'function' ||
        typeof auth.ticket !== 'function' || typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    if (policy !== undefined && !(policy instanceof VerificationPolicy)) {
      throw new TypeError('Geçersiz doğrulama politikası')
    }
    if (authorize !== undefined && typeof authorize !== 'function') {
      throw new TypeError('Geçersiz uygulama yetki denetimi')
    }
    this.#auth = auth
    this.#policy = policy
    this.#authorizeApp = authorize
  }

  levelFor(operation) {
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (operation === undefined) {
      const maxAge = typeof this.#auth.maxAge === 'function' ? this.#auth.maxAge() : undefined
      return maxAge === undefined ? undefined : new VerificationLevel({maxAge})
    }
    return this.#policy ? this.#policy.levelFor(operation) : this.#auth.verificationLevel(operation)
  }

  async verify(...args) {
    return (await this.verifySession(...args)).identity
  }

  async verifySession(operation) {
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const isOrgPolicyTarget = operation === undefined ||
      (isPlainObject(operation) && Object.keys(operation).length === 1 && Object.hasOwn(operation, 'organization'))
    const target = isOrgPolicyTarget
      ? operation
      : (operation instanceof VerificationLevel ? operation : this.levelFor(operation))
    await this.#auth.verifyIdentity(target)
    const identity = this.#auth.identity
    if (!identity) throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    const ticket = this.#auth.ticket()
    if (!this.#auth.isVerifiedFor(target)) {
      throw Object.assign(new Error('Doğrulama düzeyi yetersiz'), {code: 'INSUFFICIENT_VERIFICATION'})
    }
    if (this.#authorizeApp) {
      const allowed = await this.#authorizeApp(identity, operation)
      if (allowed !== true) {
        throw Object.assign(new Error('Bu işlem için uygulama yetkisi yok'), {code: 'FORBIDDEN'})
      }
    }
    if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    if (!this.#auth.isVerifiedFor(target)) {
      throw Object.assign(new Error('Doğrulama süresi doldu'), {code: 'INSUFFICIENT_VERIFICATION'})
    }
    return {identity, ticket}
  }

  async run(operation, action) {
    if (arguments.length === 1 && typeof operation === 'function') {
      return this.run(undefined, operation)
    }
    if (arguments.length > 2 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    if (typeof action !== 'function') throw new TypeError('Geçersiz işlem eylemi')
    const {identity, ticket} = await this.verifySession(operation)
    if (ticket === undefined || !this.#auth.isCurrent(ticket)) {
      throw new Error('Oturum değişti')
    }
    return action({identity, ticket})
  }
}

// Guards protected application operations when the session store fails or recovers.
// Keeps Keycloak session verification strictly separate from application-owned permissions.
export class SessionStoreGuard {
  #auth
  #authorizeApp
  #store
  #onStore
  #closed = false

  constructor(auth, {authorize, store} = {}) {
    if (!auth || typeof auth.authorize !== 'function' || typeof auth.ticket !== 'function' ||
        typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    if (authorize !== undefined && typeof authorize !== 'function') {
      throw new TypeError('Geçersiz uygulama yetki denetimi')
    }
    if (store !== undefined && store !== false && typeof store?.addEventListener !== 'function') {
      throw new TypeError('Geçersiz oturum deposu kaynağı')
    }
    this.#auth = auth
    this.#authorizeApp = authorize
    if (store) {
      this.#store = store
      this.#onStore = () => {
        if (!this.#closed && this.#auth.state?.status === 'unavailable') {
          this.recheck().catch(() => {})
        }
      }
      for (const type of ['ready', 'up']) store.addEventListener(type, this.#onStore)
    }
  }

  recheck() {
    if (this.#closed) return Promise.reject(new Error('Oturum koruyucusu kapalı'))
    if (arguments.length > 0) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return typeof this.#auth.recheckSession === 'function'
      ? this.#auth.recheckSession()
      : this.#auth.authorize()
  }

  async verify(context) {
    if (this.#closed) throw new Error('Oturum koruyucusu kapalı')
    if (arguments.length > 1 || hasCredentialField(context)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    await this.#auth.authorize()
    if (this.#closed) throw new Error('Oturum koruyucusu kapalı')
    const identity = this.#auth.identity
    const ticket = this.#auth.ticket()
    if (!this.#auth.state?.authenticated || !identity || ticket === undefined) {
      throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    }
    if (this.#authorizeApp) {
      const allowed = await this.#authorizeApp(identity, context)
      if (allowed !== true) {
        throw Object.assign(new Error('Bu işlem için uygulama yetkisi yok'), {code: 'FORBIDDEN'})
      }
    }
    if (this.#closed || !this.#auth.isCurrent(ticket) ||
        this.#auth.identity?.issuer !== identity.issuer ||
        this.#auth.identity?.subject !== identity.subject) {
      throw new Error('Oturum değişti')
    }
    return Object.freeze({identity, ticket})
  }

  async run(action, context) {
    if (this.#closed) throw new Error('Oturum koruyucusu kapalı')
    if (typeof action !== 'function') throw new TypeError('Geçersiz işlem eylemi')
    if (arguments.length > 2 || hasCredentialField(context)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const {identity, ticket} = await this.verify(context)
    if (this.#closed || !this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    const result = await action({identity, ticket})
    if (this.#closed || !this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    return result
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    if (this.#store && this.#onStore) {
      for (const type of ['ready', 'up']) this.#store.removeEventListener?.(type, this.#onStore)
    }
    this.#store = undefined
    this.#onStore = undefined
  }
}
