// Client side: HTTP gateway and headless panel state. Never keeps tokens or secrets.
import {ALIAS, CONTROL, hasLoginCredentialField, isPlainObject, trustedUrl} from './config-audit-rules.mjs'

// Client-side HTTP gateway separated from headless UI state. Uses the Keycloak adapter's current
// access token over a trusted origin and never exposes tokens or secrets.
export class IdentityConfigGateway {
  #client
  #endpoint
  #fetch

  constructor(client, {endpoint, fetch = globalThis.fetch} = {}) {
    if (!client || typeof client !== 'object') throw new TypeError('Eksik kimlik bağdaştırıcısı')
    const url = trustedUrl(endpoint, {allowLocalHttp: true})
    if (!url) throw new TypeError('Geçersiz yönetim uç noktası')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#endpoint = url.href.replace(/\/+$/, '')
    this.#fetch = fetch
  }

  async #request(method, path, {query, body} = {}) {
    const token = this.#client.token
    if (typeof token !== 'string' || !token || CONTROL.test(token)) {
      throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    }
    const url = new URL(this.#endpoint + path)
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined) url.searchParams.set(key, String(value))
      }
    }
    if (this.#client.token !== token) throw new Error('Oturum değişti')
    const response = await this.#fetch(url.href, {
      method,
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      headers: {
        authorization: 'Bearer ' + token,
        accept: 'application/json',
        ...(body !== undefined ? {'content-type': 'application/json'} : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
    if (this.#client.token !== token) throw new Error('Oturum değişti')
    let payload = null
    try { payload = await response.json() } catch { payload = null }
    if (response.status === 401) throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
    if (response.status === 403) throw Object.assign(new Error('Bu işlem için yönetici yetkisi gerekli'), {code: 'FORBIDDEN'})
    if (response.status === 404) throw Object.assign(new Error('Yapılandırma bulunamadı'), {code: 'NOT_FOUND'})
    if (response.status === 400) {
      throw Object.assign(new Error(typeof payload?.error === 'string' ? payload.error : 'Geçersiz yapılandırma ayarı'), {code: 'INVALID_CONFIG'})
    }
    if (!response.ok) throw new Error('Kimlik yapılandırması hizmeti isteği tamamlamadı')
    return payload
  }

  async history(options = {}) {
    if (!isPlainObject(options) || hasLoginCredentialField(options)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const payload = await this.#request('GET', '/history', {query: options})
    return Array.isArray(payload?.entries) ? payload.entries : []
  }

  async updateRealm(patch) {
    if (!isPlainObject(patch) || hasLoginCredentialField(patch)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    return this.#request('PUT', '/realm', {body: patch})
  }

  async updateProvider(alias, patch) {
    if (typeof alias !== 'string' || !ALIAS.test(alias)) throw new TypeError('Geçersiz sağlayıcı adı')
    if (!isPlainObject(patch) || hasLoginCredentialField(patch) ||
        (isPlainObject(patch.config) && hasLoginCredentialField(patch.config))) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    return this.#request('PUT', '/providers/' + encodeURIComponent(alias), {body: patch})
  }
}

// Headless UI controller for identity configuration management and change history.
// Separated from the Keycloak adapter; never accepts passwords or keeps tokens/secrets in state.
export class IdentityConfigPanel {
  #auth
  #gateway
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', entries: Object.freeze([])})
  #pending = null

  constructor(auth, gateway) {
    if (!auth || typeof auth.authorize !== 'function' || typeof auth.subscribe !== 'function' ||
        typeof auth.ticket !== 'function' || typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    for (const method of ['history', 'updateRealm', 'updateProvider']) {
      if (typeof gateway?.[method] !== 'function') throw new TypeError('Eksik yapılandırma geçidi')
    }
    this.#auth = auth
    this.#gateway = gateway
    auth.subscribe(state => {
      if (!state.authenticated && (this.#state.status !== 'idle' || this.#state.entries.length > 0)) {
        this.#publish('idle', [])
      }
    })
  }

  get state() { return this.#state }

  subscribe(listener) {
    if (typeof listener !== 'function') throw new TypeError('Geçersiz dinleyici')
    this.#listeners.add(listener)
    listener(this.#state)
    return () => this.#listeners.delete(listener)
  }

  #publish(status, entries = this.#state.entries) {
    this.#state = Object.freeze({status, entries: Object.freeze([...entries])})
    for (const listener of [...this.#listeners]) listener(this.#state)
  }

  #fail() {
    if (this.#auth.state?.authenticated) this.#publish('error')
    else this.#publish('idle', [])
  }

  #exclusive(task) {
    if (this.#pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    const run = task().finally(() => { this.#pending = null })
    this.#pending = run
    return run
  }

  load(options = {}) {
    if (arguments.length > 1 || !isPlainObject(options) || hasLoginCredentialField(options)) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        const entries = await this.#gateway.history(options)
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', entries)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  updateRealm(patch) {
    if (arguments.length !== 1 || !isPlainObject(patch) || hasLoginCredentialField(patch)) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    return this.#exclusive(async () => {
      this.#publish('updating')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const result = await this.#gateway.updateRealm(patch)
        const entries = await this.#gateway.history()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', entries)
        return result.entry
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  updateProvider(alias, patch) {
    if (arguments.length !== 2 || !isPlainObject(patch) || hasLoginCredentialField(patch) ||
        (isPlainObject(patch.config) && hasLoginCredentialField(patch.config))) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    return this.#exclusive(async () => {
      this.#publish('updating')
      try {
        await this.#auth.authorize()
        const ticket = this.#auth.ticket()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const result = await this.#gateway.updateProvider(alias, patch)
        const entries = await this.#gateway.history()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', entries)
        return result.entry
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }
}
