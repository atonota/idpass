import {AppRegistration} from '../../registration.mjs'

// React sign-in with idpass. keycloak-js runs the code flow with S256 PKCE.
// The return is accepted only for the state this tab started, and only after
// IdentityTokenVerifier checked signature, audience, expiry, issuer and nonce.
// No token ever reaches the React state.
const PENDING_MS = 10 * 60 * 1000
const CALLBACK_PARAMS = ['code', 'state', 'session_state', 'iss', 'error', 'error_description', 'error_uri']
const INIT_OPTIONS = Object.freeze({
  flow: 'standard', pkceMethod: 'S256', responseMode: 'fragment', checkLoginIframe: false, useNonce: true,
})

const snapshotOf = (status, identity = null) =>
  Object.freeze({status, authenticated: status === 'authenticated', identity})

const ERROR_PARAMS = ['error', 'error_description', 'error_uri']

const filled = value => typeof value === 'string' && value !== ''
const decode = text => decodeURIComponent(text.replaceAll('+', ' '))

// Reads a callback fragment strictly. A second '#', a pair without a name or '=',
// or a broken escape makes the whole fragment malformed.
function fragmentPairs(raw) {
  if (raw.includes('#')) return null
  const pairs = []
  for (const part of raw.split('&')) {
    const at = part.indexOf('=')
    if (at < 1) return null
    try { pairs.push([decode(part.slice(0, at)), decode(part.slice(at + 1))]) } catch { return null }
  }
  return pairs
}

// found: the address carries callback data anywhere. valid: the data is one clean code return
// to the registered address. denied: one clean error return, for example a cancelled sign-in.
function readCallback(href, redirectUri, issuer) {
  const cut = href.indexOf('#')
  const base = cut < 0 ? href : href.slice(0, cut)
  const raw = cut < 0 ? '' : href.slice(cut + 1)
  const url = new URL(href)
  const loose = new URLSearchParams(raw)
  const inQuery = CALLBACK_PARAMS.some(name => url.searchParams.has(name))
  if (!inQuery && !CALLBACK_PARAMS.some(name => loose.has(name))) return {found: false, url}
  const invalid = {found: true, valid: false, denied: false, url}
  if (inQuery || base !== redirectUri) return invalid
  const pairs = fragmentPairs(raw)
  if (!pairs) return invalid
  const values = new Map()
  for (const [name, value] of pairs) {
    if (!CALLBACK_PARAMS.includes(name) || values.has(name)) return invalid
    values.set(name, value)
  }
  const state = values.get('state')
  if (!filled(state)) return invalid
  if (values.has('iss') && values.get('iss') !== issuer) return invalid
  const failed = ERROR_PARAMS.some(name => values.has(name))
  if (values.has('code')) {
    if (failed || !filled(values.get('code'))) return invalid
    return {found: true, valid: true, denied: false, url, state}
  }
  return {...invalid, state, denied: values.get('error') === 'access_denied'}
}

function decodeJwtPayload(jwt) {
  if (typeof jwt !== 'string') return null
  const parts = jwt.split('.')
  if (parts.length !== 3 || !parts[1]) return null
  try {
    const base64 = parts[1].replaceAll('-', '+').replaceAll('_', '/').padEnd(Math.ceil(parts[1].length / 4) * 4, '=')
    const binary = atob(base64)
    const bytes = Uint8Array.from(binary, ch => ch.charCodeAt(0))
    return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes))
  } catch {
    return null
  }
}

export class ReactLogin {
  #registration
  #issuer
  #adapter
  #verifier
  #storage
  #location
  #history
  #now
  #expiresAt = null
  #expiryTimer = null
  #listeners = new Set()
  #snapshot = snapshotOf('idle')
  #started = null

  // app: {url, realm, clientId, redirectUri}. Keycloak: the keycloak-js class.
  // verifier: an IdentityTokenVerifier for the same realm and client.
  constructor({app, Keycloak, verifier, storage = globalThis.sessionStorage, location = globalThis.location,
    history = globalThis.history, now = () => Date.now()} = {}) {
    if (typeof Keycloak !== 'function') throw new TypeError('Keycloak bağdaştırıcısı zorunlu')
    const registration = new AppRegistration(app)
    const config = registration.config
    if (typeof verifier?.verify !== 'function' || verifier.clientId !== config.clientId ||
        verifier.issuer !== `${config.url}/realms/${config.realm}`) {
      throw new TypeError('Geçersiz kimlik doğrulayıcı')
    }
    if (typeof storage?.getItem !== 'function' || typeof storage?.setItem !== 'function' ||
        typeof storage?.removeItem !== 'function') throw new TypeError('Geçersiz tarayıcı deposu')
    if (typeof location?.href !== 'string' || typeof location?.assign !== 'function') {
      throw new TypeError('Geçersiz sayfa adresi')
    }
    if (typeof history?.replaceState !== 'function') throw new TypeError('Geçersiz tarayıcı geçmişi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    this.#registration = config
    this.#issuer = verifier.issuer
    this.#verifier = verifier
    this.#storage = storage
    this.#location = location
    this.#history = history
    this.#now = now
    this.#adapter = new Keycloak(registration.adapterConfig)
    this.#adapter.onTokenExpired = () => {
      this.#expiresAt = null
      this.#drop()
      if (this.#snapshot.authenticated) this.#publish('guest')
    }
  }

  get snapshot() { return this.#isExpired() ? snapshotOf('guest') : this.#snapshot }
  get listenerCount() { return this.#listeners.size }

  // Returns the function that removes the listener.
  subscribe(listener) {
    if (typeof listener !== 'function') throw new TypeError('Geçersiz giriş dinleyicisi')
    this.#expireIfNeeded()
    this.#listeners.add(listener)
    if (this.#listeners.size === 1) this.#watchExpiry()
    return () => {
      this.#listeners.delete(listener)
      if (!this.#listeners.size) this.#watchExpiry()
    }
  }

  // Runs once per page. Several calls share the same start.
  start() {
    this.#expireIfNeeded()
    this.#started ??= this.#begin().catch(() => {
      this.#expiresAt = null
      this.#drop()
      this.#publish('error')
    })
    return this.#started.then(() => {
      this.#expireIfNeeded()
      return this.#snapshot
    })
  }

  // Sends the browser to the idpass sign-in page.
  async signIn() {
    await this.start()
    this.#expireIfNeeded()
    if (this.#snapshot.authenticated) return this.#snapshot
    const url = this.#checkLoginUrl(await this.#adapter.createLoginUrl({redirectUri: this.#registration.redirectUri}))
    const state = url.searchParams.get('state')
    const nonce = url.searchParams.get('nonce')
    this.#storage.setItem(this.#pendingKey, JSON.stringify({state, nonce, at: this.#now()}))
    this.#location.assign(url.href)
    return this.#snapshot
  }

  get #pendingKey() { return 'idpass:react:login:' + this.#registration.clientId }

  async #begin() {
    this.#publish('loading')
    const callback = readCallback(this.#location.href, this.#registration.redirectUri, this.#issuer)
    const pending = callback.found ? this.#takePending() : null
    const matches = callback.valid && Boolean(pending) && callback.state === pending.state
    // keycloak-js never sees a return that is malformed or that this tab did not start.
    if (callback.found && !matches) this.#scrub(callback.url)
    await this.#adapter.init({...INIT_OPTIONS})
    if (!matches) {
      this.#drop()
      const cancelled = callback.denied && pending && callback.state === pending.state
      this.#publish(callback.found && !cancelled ? 'rejected' : 'guest')
      return
    }
    let identity
    try {
      const adapter = this.#adapter
      if (adapter.authenticated !== true || !filled(adapter.idToken)) throw new Error('token')
      identity = await this.#verifier.verify(adapter.idToken, {nonce: pending.nonce})
      // The access token must belong to the same person and the same app.
      const access = adapter.tokenParsed
      if (!adapter.authenticated || !access || access.sub !== identity.subject || access.iss !== identity.issuer ||
          access.azp !== this.#registration.clientId) throw new Error('token')
      if (access.exp !== undefined && (!Number.isFinite(access.exp) || access.exp * 1000 <= this.#now())) {
        throw new Error('token')
      }
      const idPayload = decodeJwtPayload(adapter.idToken)
      const ends = [idPayload?.exp, access.exp].filter(Number.isFinite).map(sec => sec * 1000)
      if (ends.some(ms => ms <= this.#now())) throw new Error('token')
      this.#expiresAt = ends.length > 0 ? Math.min(...ends) : null
    } catch {
      this.#expiresAt = null
      this.#drop()
      this.#publish('rejected')
      return
    }
    this.#publish('authenticated', Object.freeze({issuer: identity.issuer, subject: identity.subject}))
  }

  // Keycloak reports access-token expiry. The verified ID token can expire sooner.
  #watchExpiry() {
    clearTimeout(this.#expiryTimer)
    this.#expiryTimer = null
    if (!this.#listeners.size || !this.#snapshot.authenticated || this.#expiresAt === null) return
    const delay = Math.min(2_147_483_647, Math.max(0, this.#expiresAt - this.#now()))
    this.#expiryTimer = setTimeout(() => {
      this.#expireIfNeeded()
      if (this.#snapshot.authenticated) this.#watchExpiry()
    }, delay)
    this.#expiryTimer.unref?.()
  }

  #isExpired() {
    if (!this.#snapshot.authenticated) return false
    if (this.#expiresAt !== null && this.#now() >= this.#expiresAt) return true
    if (typeof this.#adapter.isTokenExpired === 'function') {
      try { return this.#adapter.isTokenExpired() === true } catch { return true }
    }
    return false
  }

  #expireIfNeeded() {
    if (!this.#isExpired()) return
    this.#expiresAt = null
    this.#drop()
    this.#publish('guest')
  }

  // The saved state is used once. An old or broken entry counts as missing.
  #takePending() {
    let raw = null
    try { raw = this.#storage.getItem(this.#pendingKey) } finally { this.#storage.removeItem(this.#pendingKey) }
    if (!filled(raw)) return null
    let saved
    try { saved = JSON.parse(raw) } catch { return null }
    const now = this.#now()
    if (!saved || !filled(saved.state) || !filled(saved.nonce) || !Number.isFinite(saved.at) ||
        saved.at > now || now - saved.at > PENDING_MS) return null
    return saved
  }

  #checkLoginUrl(value) {
    const fail = () => { throw new Error('Geçersiz giriş adresi') }
    if (!filled(value)) fail()
    let url
    try { url = new URL(value) } catch { fail() }
    const {url: server, realm, clientId, redirectUri} = this.#registration
    const params = url.searchParams
    if (url.username || url.password || url.hash ||
        url.origin + url.pathname !== `${server}/realms/${encodeURIComponent(realm)}/protocol/openid-connect/auth` ||
        params.get('client_id') !== clientId || params.get('redirect_uri') !== redirectUri ||
        params.get('response_type') !== 'code' || params.get('response_mode') !== 'fragment' ||
        params.get('code_challenge_method') !== 'S256' || !filled(params.get('code_challenge')) ||
        !filled(params.get('state')) || !filled(params.get('nonce')) ||
        !(params.get('scope') ?? '').split(' ').includes('openid')) fail()
    return url
  }

  #scrub(url) {
    const clean = new URL(url.href)
    clean.hash = ''
    for (const name of CALLBACK_PARAMS) clean.searchParams.delete(name)
    this.#history.replaceState(this.#history.state ?? null, '', clean.href)
  }

  #drop() {
    if (this.#adapter.authenticated || this.#adapter.token || this.#adapter.idToken) {
      try { this.#adapter.clearToken?.() } catch {}
    }
  }

  #publish(status, identity = null) {
    this.#snapshot = snapshotOf(status, identity)
    this.#watchExpiry()
    for (const listener of [...this.#listeners]) {
      try { listener(this.#snapshot) } catch {}
    }
  }
}

// React hook. Pass React itself: useIdpassLogin(React, login).
// The listener is removed when the component closes.
export function useIdpassLogin(react, login) {
  if (typeof react?.useState !== 'function' || typeof react?.useEffect !== 'function') {
    throw new TypeError('React kancaları zorunlu')
  }
  if (!(login instanceof ReactLogin)) throw new TypeError('Geçersiz giriş')
  const [snapshot, setSnapshot] = react.useState(login.snapshot)
  react.useEffect(() => {
    const stop = login.subscribe(setSnapshot)
    setSnapshot(login.snapshot)
    login.start()
    return stop
  }, [login])
  return snapshot
}
