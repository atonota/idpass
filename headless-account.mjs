import {accountOrigin} from './account-origin.mjs'
import {DirectoryAccounts} from './directory.mjs'
import {owners} from './headless-idpass-state.mjs'
import {Idpass} from './headless-idpass.mjs'
import {ALLOWED_PROFILE_FIELDS, EDITABLE_PROFILE_FIELDS, PROFILE_FIELD_SPECS, projectAllowedProfile, resolveUpdatedNames, validateUpdateShape} from './headless-profile-rules.mjs'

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
  #editable = EDITABLE_PROFILE_FIELDS
  #owned = new Set()
  #fields = PROFILE_FIELD_SPECS

  // directory: the corporate directory that owns some fields. Those fields are updated only in the directory.
  constructor(auth, gateway, {directory} = {}) {
    if (!(auth instanceof Idpass)) throw new TypeError('Geçersiz kimlik istemcisi')
    if (!gateway || typeof gateway.read !== 'function' || typeof gateway.write !== 'function') {
      throw new TypeError('Geçersiz hesap bağlantısı')
    }
    if (directory !== undefined && directory !== null && !(directory instanceof DirectoryAccounts)) {
      throw new TypeError('Geçersiz dizin bağlantısı')
    }
    if (directory) {
      this.#owned = new Set(directory.owned)
      this.#editable = Object.freeze(EDITABLE_PROFILE_FIELDS.filter(field => !this.#owned.has(field)))
      this.#fields = Object.freeze(Object.fromEntries(Object.entries(PROFILE_FIELD_SPECS).map(([field, spec]) =>
        [field, this.#owned.has(field) ? Object.freeze({...spec, editable: false}) : spec])))
    }
    this.#auth = auth
    this.#gateway = gateway
    this.#unsubscribe = auth.subscribe(state => {
      if (!state.authenticated) this.clear()
    })
  }

  get allowedFields() { return ALLOWED_PROFILE_FIELDS }
  get editableFields() { return this.#editable }
  get fields() { return this.#fields }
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
    this.#guardSession(ticket, before)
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
    const ticket = this.#auth.ticket()
    const before = this.#auth.identity
    return this.#serialize(async () => {
      await this.#auth.authorize()
      if (this.#closed) throw new Error('Profil kapalı')
      if (ticket === undefined || !before) throw new Error('Giriş gerekli')
      const raw = await this.#callProvider(ticket, before, () => this.#gateway.read(before))
      const projected = projectAllowedProfile(raw)
      this.#guardSession(ticket, before)
      this.#publish(projected)
      return projected
    })
  }

  update(changes) {
    const ticket = this.#auth.ticket()
    const before = this.#auth.identity
    return this.#serialize(async () => {
      await this.#auth.authorize()
      if (this.#closed) throw new Error('Profil kapalı')
      const shape = validateUpdateShape(changes)
      if (Object.keys(changes).some(field => this.#owned.has(field))) {
        throw new Error('Bu alan kurum dizininden gelir')
      }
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
      this.#guardSession(ticket, before)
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

// Keycloak Account REST API connection. Returns only display fields: no session ids or tokens.
export class KeycloakUsers {
  #client
  #fetch

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  #url(subject) {
    if (!subject || subject === "." || subject === "..") throw new Error("Geçersiz kişi")
    const client = this.#client
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    return base + '/admin/realms/' + encodeURIComponent(client.realm) + '/users/' + encodeURIComponent(subject)
  }

  async #request(subject, method, body) {
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const headers = {Authorization: 'Bearer ' + this.#client.token, Accept: 'application/json'}
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    const response = await this.#fetch(this.#url(subject), {
      method, headers, credentials: 'omit', redirect: 'error',
      ...(body === undefined ? {} : {body: JSON.stringify(body)}),
    })
    if (response?.status === 403 || response?.status === 401) throw new Error('Kimlik sağlayıcı izin vermedi')
    if (response?.status === 404) throw new Error('Kullanıcı bulunamadı')
    if (!response?.ok) throw new Error('Kimlik sağlayıcı yanıt vermedi')
    return response
  }

  async #read(subject) {
    const user = await (await this.#request(subject, 'GET')).json()
    if (!user || typeof user !== 'object' || user.id !== subject || typeof user.enabled !== 'boolean') {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    return user
  }

  // Send only the changed flag to avoid overwriting concurrent profile edits. Reads it again to confirm.
  async disable(subject, current = () => true) {
    const token = this.#client.token
    const url = this.#url(subject)
    const check = () => {
      if (!current() || this.#client.token !== token || this.#url(subject) !== url) throw new Error('Oturum değişti')
    }
    check()
    const user = await this.#read(subject)
    check()
    if (user.enabled) await this.#request(subject, 'PUT', {enabled: false})
    check()
    if ((await this.#read(subject)).enabled !== false) throw new Error('Hesap dondurulamadı')
    check()
  }
}

export class KeycloakSessions {
  #client
  #fetch

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  // Ends every session of this person except the current one. The caller ends the current one.
  async endOthers() {
    const client = this.#client
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    const url = base + '/realms/' + encodeURIComponent(client.realm) + '/account/sessions'
    const response = await this.#fetch(url, {
      method: 'DELETE', redirect: 'error',
      headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'},
      credentials: 'omit',
    })
    if (!response?.ok) throw new Error('Hesap hizmeti yanıt vermedi')
  }
}

export class RemoteSessions {
  #client
  #fetch
  #owners = new WeakMap()

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  #url(path) {
    const client = this.#client
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    return base + '/realms/' + encodeURIComponent(client.realm) + '/account/sessions' + path
  }

  async #request(method, path) {
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const url = this.#url(path)
    try {
      const response = await this.#fetch(url, {
        method,
        headers: {Authorization: 'Bearer ' + this.#client.token, Accept: 'application/json'},
        credentials: 'omit', redirect: 'error',
      })
      if (!response?.ok) throw new Error()
      return method === 'GET' ? await response.json() : undefined
    } catch {
      throw new Error('Hesap hizmeti yanıt vermedi')
    }
  }

  // Keycloak 26 groups sessions by device. Each session gets its device's fields.
  async #raw() {
    const body = await this.#request('GET', '/devices')
    if (!Array.isArray(body)) throw new Error('Hesap hizmeti yanıt vermedi')
    return body.flatMap(device => (Array.isArray(device?.sessions) ? device.sessions : [])
      .filter(item => typeof item?.id === 'string' && item.id)
      .map(item => ({...item, os: device.os, osVersion: device.osVersion, device: device.device,
        mobile: device.mobile, browser: item.browser ?? device.browser})))
  }

  async list(identity) {
    return Object.freeze((await this.#raw()).map(item => {
      const view = RemoteSessions.#view(item)
      this.#owners.set(view, Object.freeze({id: item.id, issuer: identity.issuer, subject: identity.subject}))
      return view
    }))
  }

  owner(session) {
    return session !== null && typeof session === 'object' ? this.#owners.get(session) : undefined
  }

  async find(id) {
    const item = (await this.#raw()).find(candidate => candidate.id === id)
    return item ? {current: item.current === true} : null
  }

  end(id) {
    if (typeof id !== "string" || !id || id === '.' || id === '..') throw new Error('Geçersiz oturum')
    return this.#request('DELETE', '/' + encodeURIComponent(id))
  }

  static #text(value) { return typeof value === 'string' && value ? value : null }
  // Keycloak sends seconds. The view gets milliseconds for Date.
  static #time(value) { return Number.isFinite(value) && value > 0 ? value * 1000 : null }

  static #view(item) {
    return Object.freeze({
      os: RemoteSessions.#text(item.os),
      osVersion: RemoteSessions.#text(item.osVersion),
      browser: RemoteSessions.#text(item.browser),
      device: RemoteSessions.#text(item.device),
      mobile: item.mobile === true,
      ipAddress: RemoteSessions.#text(item.ipAddress),
      started: RemoteSessions.#time(item.started),
      lastAccess: RemoteSessions.#time(item.lastAccess),
      expires: RemoteSessions.#time(item.expires),
      current: item.current === true,
      apps: Object.freeze((Array.isArray(item.clients) ? item.clients : [])
        .map(app => RemoteSessions.#text(app?.clientName) ?? RemoteSessions.#text(app?.clientId))
        .filter(Boolean)),
    })
  }
}

export class AccountSessions {
  #client
  #fetch

  constructor(client, fetch) {
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  async devices() {
    const client = this.#client
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    let body
    try {
      const response = await this.#fetch(base + '/realms/' + encodeURIComponent(client.realm) + '/account/sessions/devices', {
        method: 'GET',
        headers: {Authorization: 'Bearer ' + client.token, Accept: 'application/json'},
        credentials: 'omit', redirect: 'error',
      })
      if (!response?.ok) throw new Error()
      body = await response.json()
    } catch {
      throw new Error('Hesap hizmeti yanıt vermedi')
    }
    if (!Array.isArray(body)) throw new Error('Hesap hizmeti yanıt vermedi')
    return Object.freeze(body.map(device => AccountSessions.#device(device)))
  }

  static #text(value) { return typeof value === 'string' && value ? value : null }
  // Keycloak sends seconds. The view gets milliseconds for Date.
  static #time(value) { return Number.isFinite(value) && value > 0 ? value * 1000 : null }

  static #device(device) {
    const sessions = (Array.isArray(device?.sessions) ? device.sessions : []).map(session => Object.freeze({
      browser: AccountSessions.#text(session?.browser),
      ipAddress: AccountSessions.#text(session?.ipAddress),
      started: AccountSessions.#time(session?.started),
      lastAccess: AccountSessions.#time(session?.lastAccess),
      expires: AccountSessions.#time(session?.expires),
      current: session?.current === true,
      apps: Object.freeze((Array.isArray(session?.clients) ? session.clients : [])
        .map(app => AccountSessions.#text(app?.clientName) ?? AccountSessions.#text(app?.clientId))
        .filter(Boolean)),
    }))
    const times = sessions.map(session => session.lastAccess).filter(time => time !== null)
    return Object.freeze({
      os: AccountSessions.#text(device?.os),
      osVersion: AccountSessions.#text(device?.osVersion),
      browser: AccountSessions.#text(device?.browser),
      device: AccountSessions.#text(device?.device),
      mobile: device?.mobile === true,
      current: device?.current === true || sessions.some(session => session.current),
      lastAccess: times.length ? Math.max(...times) : AccountSessions.#time(device?.lastAccess),
      sessions: Object.freeze(sessions),
    })
  }
}

