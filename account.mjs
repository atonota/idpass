// Sign-in methods and step-up protected device management of the current account. The view never sees tokens or session ids.
import {SensitiveActionGuard, VerificationLevel, VerificationPolicy} from './headless.mjs'

export {SensitiveActionGuard, VerificationLevel, VerificationPolicy}

const SIGN_IN_CATEGORIES = new Set(['basic-authentication', 'passwordless'])
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/

function cleanLabel(value, fallback = '') {
  if (typeof value !== 'string') return fallback
  const cleaned = value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 128)
  return cleaned || fallback
}

function cleanIdentifier(value, message) {
  if (typeof value !== 'string') throw new TypeError(message)
  const trimmed = value.trim()
  if (!trimmed || trimmed === '.' || trimmed === '..' || trimmed.length > 256 ||
      CONTROL_CHARS.test(trimmed) || /[/?#\\]/.test(trimmed)) {
    throw new TypeError(message)
  }
  return trimmed
}

// Talks to the Keycloak 26 Account REST API with the user's own access token.
export class KeycloakAccount {
  #client
  #fetch

  constructor(client, {fetch = globalThis.fetch} = {}) {
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch
  }

  #url(path) {
    const client = this.#client
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm) throw new Error('Hesap hizmeti bulunamadı')
    const url = new URL(base)
    if (url.username || url.password || url.search || url.hash || client.realm === '.' || client.realm === '..' ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost','127.0.0.1'].includes(url.hostname)))) {
      throw new Error('Geçersiz hesap adresi')
    }
    return base + '/realms/' + encodeURIComponent(client.realm) + '/account' + path
  }

  async #request(method, path) {
    const token = this.#client.token
    if (typeof token !== 'string' || !token) throw new Error('Giriş gerekli')
    const response = await this.#fetch(this.#url(path), {
      method, redirect: 'error',
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
      credentials: 'omit',
      cache: 'no-store',
    })
    if (method === 'DELETE' && response.status === 404 && path.startsWith('/sessions/')) return null
    if (!response.ok) throw new Error('Hesap hizmeti isteği tamamlamadı')
    return method === 'GET' ? response.json() : null
  }

  // Only methods that can sign the person in alone. Second factors such as OTP do not count.
  async methods() {
    const [credentials, links] = await Promise.all([
      this.#request('GET', '/credentials'),
      this.#request('GET', '/linked-accounts'),
    ])
    const methods = []
    for (const credential of Array.isArray(credentials) ? credentials : []) {
      if (SIGN_IN_CATEGORIES.has(credential?.category) && typeof credential.type === 'string' &&
          Array.isArray(credential.userCredentialMetadatas) && credential.userCredentialMetadatas.length > 0) {
        methods.push(Object.freeze({id: credential.type, kind: 'credential', label: String(credential.displayName ?? credential.type)}))
      }
    }
    for (const link of Array.isArray(links) ? links : []) {
      if (link?.connected === true && typeof link.providerAlias === 'string' && link.providerAlias &&
          typeof link.linkInfo?.userId === 'string' && link.linkInfo.userId) {
        methods.push(Object.freeze({id: link.providerAlias, kind: 'link', label: String(link.displayName ?? link.providerAlias)}))
      }
    }
    return methods
  }

  // Aliases of providers the realm offers that are not yet linked to this account.
  async linkableProviders() {
    const links = await this.#request('GET', '/linked-accounts')
    return (Array.isArray(links) ? links : [])
      .filter(link => link?.connected === false && typeof link.providerAlias === 'string' && link.providerAlias)
      .map(link => link.providerAlias)
  }

  // Starts Keycloak's idp_link action for the signed-in user. Keycloak links the identity only to this
  // account. It refuses an identity that already belongs to another account. Email is never compared.
  link(providerAlias, {redirectUri} = {}) {
    const alias = cleanIdentifier(providerAlias, 'Geçersiz sağlayıcı')
    if (typeof this.#client.token !== 'string' || !this.#client.token) return Promise.reject(new Error('Giriş gerekli'))
    if (typeof redirectUri !== 'string' || !redirectUri) return Promise.reject(new TypeError('Geçersiz dönüş adresi'))
    return this.#client.login({redirectUri, action: 'idp_link:' + alias})
  }

  // Removes only the Keycloak link. The account at the external provider stays.
  unlink(providerAlias) {
    return this.#request('DELETE', '/linked-accounts/' + encodeURIComponent(providerAlias))
  }

  // Lists active devices from Keycloak 26 Account REST API. Session ids are kept for endSession/removeDevice only.
  async devices() {
    const entries = await this.#request('GET', '/sessions/devices')
    const result = []
    const seen = new Set()
    let seq = 0
    for (const entry of Array.isArray(entries) ? entries : []) {
      if (!entry || typeof entry !== 'object') continue
      const sessions = (Array.isArray(entry.sessions) ? entry.sessions : [])
        .map(session => {
          try { return cleanIdentifier(session?.id, 'Geçersiz oturum') } catch { return null }
        })
        .filter(Boolean)
      if (sessions.length === 0) continue
      let id
      try {
        id = entry.id !== undefined ? cleanIdentifier(entry.id, 'Geçersiz cihaz') : `device-${++seq}`
      } catch {
        continue
      }
      if (seen.has(id)) continue
      seen.add(id)
      const os = cleanLabel([cleanLabel(entry.os), cleanLabel(entry.osVersion)].filter(Boolean).join(' '))
      const browser = cleanLabel(entry.browser ?? entry.sessions?.[0]?.browser)
      const current = entry.current === true || entry.sessions.some(session => session?.current === true)
      const lastAccessValues = (Array.isArray(entry.sessions) ? entry.sessions : [])
        .map(session => session?.lastAccess)
        .filter(Number.isFinite)
      const lastAccess = lastAccessValues.length > 0
        ? Math.max(...lastAccessValues)
        : (Number.isFinite(entry.lastAccess) ? entry.lastAccess : undefined)
      result.push(Object.freeze({
        id,
        device: cleanLabel(entry.device, 'Cihaz'),
        os,
        browser,
        mobile: entry.mobile === true,
        current,
        ...(lastAccess !== undefined ? {lastAccess} : {}),
        sessions: Object.freeze(sessions),
      }))
    }
    return result
  }

  // Ends a single Keycloak session of the current account.
  removeDevice(sessionId) {
    const id = cleanIdentifier(sessionId, 'Geçersiz cihaz oturumu')
    return this.#request('DELETE', '/sessions/' + encodeURIComponent(id))
  }
}

// Headless view for the "sign-in methods" screen. It protects the last sign-in path.
export class SignInMethods {
  #auth
  #account
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', methods: Object.freeze([])})
  #pending = null

  #returnTo

  constructor(auth, account, {returnTo} = {}) {
    this.#auth = auth
    this.#account = account
    this.#returnTo = returnTo
    auth.subscribe(state => {
      if (!state.authenticated && this.#state.status !== 'idle') this.#publish('idle', [])
    })
  }

  get state() { return this.#state }

  subscribe(listener) {
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status, methods = this.#state.methods) {
    this.#state = Object.freeze({status, methods: Object.freeze([...methods])})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  #exclusive(task) {
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const promise = task().finally(() => { this.#pending = null })
    this.#pending = promise
    return promise
  }

  async #fresh() {
    await this.#auth.authorize()
    const ticket = this.#auth.ticket()
    const methods = await this.#account.methods()
    if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    return {ticket, methods}
  }

  load() {
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        const {ticket, methods} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', methods)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  unlink(providerAlias) {
    return this.#exclusive(async () => {
      this.#publish('unlinking')
      try {
        // Count again on the server right before removal. A cached list may be stale.
        const {ticket, methods} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const target = methods.find(method => method.kind === 'link' && method.id === providerAlias)
        if (!target) {
          this.#publish('ready', methods)
          throw new Error('Bağlantı bulunamadı')
        }
        if (methods.filter(method => method !== target).length === 0) {
          this.#publish('needsSecondMethod', methods)
          throw Object.assign(new Error('Son giriş yolu kaldırılamaz'), {code: 'LAST_SIGN_IN_METHOD'})
        }
        await this.#account.unlink(providerAlias)
        const after = await this.#account.methods()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', after)
        return this.#state
      } catch (error) {
        if (!['ready', 'needsSecondMethod'].includes(this.#state.status)) this.#fail()
        throw error
      }
    })
  }

  // The signed-in owner links a social identity to this account. A same-email identity is never merged.
  // keycloak-js leaves the page. On return, Keycloak reports the result through auth.lastAction.
  link(providerAlias) {
    let alias
    try { alias = cleanIdentifier(providerAlias, 'Geçersiz sağlayıcı') } catch (error) { return Promise.reject(error) }
    if (!this.#auth.state.authenticated) return Promise.reject(new Error('Giriş gerekli'))
    return this.#exclusive(async () => {
      this.#publish('linking')
      try {
        const {ticket, methods} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        if (methods.some(method => method.kind === 'link' && method.id === alias)) {
          this.#publish('ready', methods)
          return this.#state
        }
        const linkable = await this.#account.linkableProviders()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        if (!linkable.includes(alias)) {
          this.#publish('ready', methods)
          throw new Error('Sağlayıcı bağlanamıyor')
        }
        const action = 'idp_link:' + alias
        const before = this.#auth.lastAction
        await this.#account.link(alias, {redirectUri: this.#returnTo})
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const result = this.#auth.lastAction
        // A browser adapter leaves the page and reports nothing here. linkResult() reads the return.
        if (result === before) {
          this.#publish('redirecting', methods)
          return this.#state
        }
        const after = await this.#account.methods()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', after)
        if (result?.action !== action || result.status !== 'success' ||
            !after.some(method => method.kind === 'link' && method.id === alias)) {
          throw new Error('Bağlantı kurulamadı')
        }
        return this.#state
      } catch (error) {
        if (this.#state.status !== 'ready') this.#fail()
        throw error
      }
    })
  }

  // After the return from Keycloak: {provider, status} with status 'linked', 'cancelled' or 'refused'.
  // The server list decides. A success in the address without a server link counts as refused.
  linkResult() {
    const result = this.#auth.lastAction
    const match = typeof result?.action === 'string' ? /^idp_link:(.+)$/.exec(result.action) : null
    if (!match || !this.#auth.state.authenticated) return Promise.resolve(null)
    const alias = match[1]
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        const {ticket, methods} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', methods)
        const linked = methods.some(method => method.kind === 'link' && method.id === alias)
        const status = result.status === 'success' && linked ? 'linked'
          : result.status === 'cancelled' ? 'cancelled' : 'refused'
        return Object.freeze({provider: alias, status})
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  #fail() {
    if (this.#auth.state.authenticated) this.#publish('error')
    else this.#publish('idle', [])
  }
}

const visibleDevice = item => Object.freeze({
  id: item.id,
  device: item.device,
  os: item.os,
  browser: item.browser,
  mobile: item.mobile,
  current: item.current,
  ...(item.lastAccess !== undefined ? {lastAccess: item.lastAccess} : {}),
})

// Headless view for active account devices. Removing a device always verifies the operation's VerificationLevel first.
export class AccountDevices {
  #auth
  #account
  #guard
  #operation
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', devices: Object.freeze([])})
  #pending = null
  #loaded = false

  constructor(auth, account, {operation = 'remove-device', policy, authorize} = {}) {
    if (!account || typeof account.devices !== 'function' || typeof account.removeDevice !== 'function') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    this.#guard = new SensitiveActionGuard(auth, {policy, authorize})
    this.#guard.levelFor(operation)
    this.#auth = auth
    this.#account = account
    this.#operation = operation
    let owner
    auth.subscribe(state => {
      if (state.status === 'reauthenticate') return
      const next = state.authenticated ? JSON.stringify([auth.identity?.issuer, auth.identity?.subject]) : undefined
      const changed = owner !== undefined && owner !== next
      owner = next
      if (!state.authenticated || changed) {
        this.#loaded = false
        if (this.#state.status !== 'idle') this.#publish('idle', [])
      }
    })
  }

  get state() { return this.#state }

  subscribe(listener) {
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  verificationLevel() {
    if (arguments.length > 0) throw new TypeError('Doğrudan parola girişi kapalı')
    return this.#guard.levelFor(this.#operation)
  }

  #sessions = new Map()

  #publish(status, devices = null) {
    if (devices) this.#sessions = new Map(devices.map(item => [item.id, JSON.stringify([...item.sessions].sort())]))
    const list = devices === null ? this.#state.devices : devices.map(visibleDevice)
    this.#state = Object.freeze({status, devices: Object.freeze([...list])})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  #exclusive(task) {
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const promise = task().finally(() => { this.#pending = null })
    this.#pending = promise
    return promise
  }

  load() {
    if (arguments.length > 0) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        const devices = await this.#account.devices()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#loaded = true
        this.#publish('ready', devices)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  remove(deviceId, ...extra) {
    if (extra.length > 0) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    let id
    try { id = cleanIdentifier(deviceId, 'Geçersiz cihaz') } catch (error) { return Promise.reject(error) }
    return this.#exclusive(async () => {
      const level = this.verificationLevel()
      this.#publish('verifying')
      try {
        const {ticket} = await this.#guard.verifySession(this.#operation)
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        if (!this.#auth.isVerifiedFor(level)) {
          throw Object.assign(new Error('Doğrulama düzeyi yetersiz'), {code: 'INSUFFICIENT_VERIFICATION'})
        }
        this.#publish('removing')
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const devices = await this.#account.devices()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#loaded = true
        const target = devices.find(device => device.id === id)
        if (!target || (this.#sessions.has(id) && this.#sessions.get(id) !== JSON.stringify([...target.sessions].sort())) ||
            (/^device-\d+$/.test(id) && !this.#sessions.has(id))) {
          this.#publish('ready', devices)
          throw Object.assign(new Error('Cihaz bulunamadı'), {code: 'DEVICE_NOT_FOUND'})
        }
        if (target.current) {
          this.#publish('ready', devices)
          throw Object.assign(new Error('Kullandığınız cihaz için çıkış yapın'), {code: 'CURRENT_DEVICE'})
        }
        for (const sessionId of target.sessions) {
          if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
          await this.#account.removeDevice(sessionId)
        }
        const after = await this.#account.devices()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', after)
        return this.#state
      } catch (error) {
        if (error?.code === 'REAUTH_CANCELLED' || error?.code === 'FORBIDDEN') {
          if (this.#auth.state.authenticated) {
            this.#publish(this.#loaded ? 'ready' : 'idle', this.#loaded ? null : [])
          } else {
            this.#loaded = false
            this.#publish('idle', [])
          }
          throw error
        }
        if (error?.code === 'AUTH_REQUIRED') {
          this.#loaded = false
          this.#publish('idle', [])
          throw error
        }
        if (!['DEVICE_NOT_FOUND', 'CURRENT_DEVICE'].includes(error?.code) || this.#state.status !== 'ready') {
          this.#fail()
        }
        throw error
      }
    })
  }

  #fail() {
    if (this.#auth.state.authenticated) this.#publish('error')
    else {
      this.#loaded = false
      this.#publish('idle', [])
    }
  }
}
