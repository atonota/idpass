import {accountOrigin} from './account-origin.mjs'
// Recognized devices of the current account. The view never sees tokens or session ids.
// Keycloak trusts a browser while it holds a live SSO session for the account (auth-cookie step).
// Forgetting the device ends those sessions, so the next sign-in there asks for proof again.

// Talks to the Keycloak 26 Account REST API with the user's own access token.
export class KeycloakDevices {
  #client
  #fetch

  constructor(client, {fetch = globalThis.fetch} = {}) {
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#client = client
    this.#fetch = fetch
  }

  #url(path) {
    const client = this.#client
    const base = accountOrigin(client)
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
      credentials: "omit",
      cache: 'no-store',
    })
    // A session that already ended needs no further action.
    if (method === 'DELETE' && response.status === 404) return null
    if (!response.ok) throw new Error('Hesap hizmeti isteği tamamlamadı')
    return method === 'GET' ? response.json() : null
  }

  // Keycloak answers only for the account that owns the token, so the list is always this account's devices.
  async list() {
    const devices = await this.#request('GET', '/sessions/devices')
    const result = []
    for (const device of Array.isArray(devices) ? devices : []) {
      if (typeof device?.id !== 'string' || !device.id) continue
      const sessions = (Array.isArray(device.sessions) ? device.sessions : [])
        .map(session => session?.id).filter(id => typeof id === 'string' && id)
      if (sessions.length === 0) continue
      const label = [device.browser, device.os].filter(part => typeof part === 'string' && part).join(', ')
      result.push(Object.freeze({
        id: device.id,
        label: label || 'Bilinmeyen cihaz',
        current: device.current === true || device.sessions.some(session => session?.current === true),
        mobile: device.mobile === true,
        lastAccess: Number.isFinite(device.lastAccess) ? device.lastAccess : undefined,
        sessions: Object.freeze(sessions),
      }))
    }
    return result
  }

  // Ends one Keycloak session of this account. The browser's SSO cookie stops counting as proof.
  endSession(sessionId) {
    if (typeof sessionId !== "string" || !sessionId || sessionId === '.' || sessionId === '..') throw new Error('Geçersiz oturum')
    return this.#request('DELETE', '/sessions/' + encodeURIComponent(sessionId))
  }
}

// Public view of a device. Session ids stay inside this module.
const visible = device => Object.freeze({
  id: device.id, label: device.label, current: device.current, mobile: device.mobile, lastAccess: device.lastAccess,
})

// Headless view for the "recognized devices" screen.
export class RecognizedDevices {
  #auth
  #devices
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', devices: Object.freeze([])})
  #pending = null

  constructor(auth, devices) {
    this.#auth = auth
    this.#devices = devices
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

  #publish(status, devices = null) {
    const list = devices === null ? this.#state.devices : devices.map(visible)
    this.#state = Object.freeze({status, devices: Object.freeze([...list])})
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
    const devices = await this.#devices.list()
    if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
    return {ticket, devices}
  }

  load() {
    return this.#exclusive(async () => {
      this.#publish('loading')
      try {
        const {ticket, devices} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', devices)
        return this.#state
      } catch (error) {
        this.#fail()
        throw error
      }
    })
  }

  // Finds the device on the server for this account, then ends only that device's sessions.
  // The device in use is not forgotten here. Use logout for it.
  forget(deviceId) {
    return this.#exclusive(async () => {
      this.#publish('forgetting')
      try {
        const {ticket, devices} = await this.#fresh()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        const target = devices.find(device => device.id === deviceId)
        if (!target) {
          this.#publish('ready', devices)
          throw Object.assign(new Error('Cihaz bulunamadı'), {code: 'DEVICE_NOT_FOUND'})
        }
        if (target.current) {
          this.#publish('ready', devices)
          throw Object.assign(new Error('Kullandığınız cihaz için çıkış yapın'), {code: 'CURRENT_DEVICE'})
        }
        for (const sessionId of target.sessions) {
          if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
          await this.#devices.endSession(sessionId)
        }
        const after = await this.#devices.list()
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#publish('ready', after)
        return this.#state
      } catch (error) {
        if (this.#state.status !== 'ready') this.#fail()
        throw error
      }
    })
  }

  #fail() {
    if (this.#auth.state.authenticated) this.#publish('error')
    else this.#publish('idle', [])
  }
}
