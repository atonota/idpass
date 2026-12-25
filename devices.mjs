import {accountOrigin} from './account-origin.mjs'
import {AccountDevices, SensitiveActionGuard, VerificationLevel, VerificationPolicy} from './account.mjs'

export {AccountDevices, SensitiveActionGuard, VerificationLevel, VerificationPolicy}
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
  #guard = null
  #operation
  #listeners = new Set()
  #state = Object.freeze({status: 'idle', devices: Object.freeze([])})
  #pending = null
  #loaded = false

  #alerts

  // alerts is optional: {forget(sessionIds)} tells the new-device alert server which sessions are forgotten.
  constructor(auth, devices, {verify = false, operation = 'remove-device', policy, authorize, alerts} = {}) {
    if (alerts !== undefined && typeof alerts?.forget !== 'function') throw new TypeError('Geçersiz uyarı bağlantısı')
    this.#auth = auth
    this.#devices = devices
    this.#alerts = alerts
    this.#operation = operation
    if (verify === true || policy !== undefined || authorize !== undefined) {
      this.#guard = new SensitiveActionGuard(auth, {policy, authorize})
      this.#guard.levelFor(operation)
    }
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

  verificationLevel() {
    if (arguments.length > 0) throw new TypeError('Doğrudan parola girişi kapalı')
    return this.#guard ? this.#guard.levelFor(this.#operation) : this.#auth.verificationLevel(this.#operation)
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
        this.#loaded = true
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
    if (arguments.length > 1) return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    return this.#exclusive(async () => {
      let verified
      if (this.#guard) {
        this.#publish('verifying')
        try {
          verified = await this.#guard.verifySession(this.#operation)
          if (!this.#auth.isCurrent(verified.ticket)) throw new Error('Oturum değişti')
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
          this.#fail()
          throw error
        }
      }
      this.#publish('forgetting')
      try {
        const {ticket, devices} = await this.#fresh()
        if (verified && verified.ticket !== ticket) throw new Error('Oturum değişti')
        if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
        this.#loaded = true
        const target = devices.find(device => device.id === deviceId)
        if (!target) {
          this.#publish('ready', devices)
          throw Object.assign(new Error('Cihaz bulunamadı'), {code: 'DEVICE_NOT_FOUND'})
        }
        if (target.current) {
          this.#publish('ready', devices)
          throw Object.assign(new Error('Kullandığınız cihaz için çıkış yapın'), {code: 'CURRENT_DEVICE'})
        }
        // The alert server forgets first. If that fails, no session ends and the person can retry.
        if (this.#alerts) {
          await this.#alerts.forget([...target.sessions])
          if (!this.#auth.isCurrent(ticket)) throw new Error('Oturum değişti')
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

// Server side, next to NewDeviceAlerts. Wraps its registry so a forgotten device counts as new again.
// Delegates forget() when the inner registry persists it, and keeps an in-memory mark otherwise.
export class ForgettingDeviceRegistry {
  #inner
  #forgotten = new Set()

  constructor(inner) {
    for (const name of ['hasDevices', 'knows', 'remember', 'seen', 'markSeen']) {
      if (typeof inner?.[name] !== 'function') throw new TypeError('Geçersiz cihaz kaydı')
    }
    this.#inner = inner
  }

  hasDevices(account) { return this.#inner.hasDevices(account) }
  async knows(account, device) {
    return !this.#forgotten.has(account + '\n' + device) && await this.#inner.knows(account, device)
  }
  async remember(account, device) {
    await this.#inner.remember(account, device)
    this.#forgotten.delete(account + '\n' + device)
  }
  seen(event) { return this.#inner.seen(event) }
  markSeen(event) { return this.#inner.markSeen(event) }
  async forget(account, device) {
    if (typeof this.#inner.forget === 'function') return this.#inner.forget(account, device)
    this.#forgotten.add(account + '\n' + device)
  }
}

const plain = (value, limit) => typeof value === 'string'
  ? value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, limit)
  : ''

// Same device key as NewDeviceAlerts: SHA-256 of the cleaned user agent and IP address.
async function deviceKey(event) {
  const text = plain(event.details?.user_agent, 200) + '\n' + plain(event.ipAddress, 64)
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
}

// Server side. Keycloak names the account from the person's own token.
// Only that account's sign-ins are read, so no other account's device can be forgotten.
export class AlertDeviceForgetting {
  #keycloak
  #registry

  constructor({keycloak, registry}) {
    if (typeof keycloak?.accountOf !== 'function' || typeof keycloak?.loginEvents !== 'function' ||
        typeof keycloak?.issuer !== 'string' || typeof registry?.forget !== 'function') {
      throw new TypeError('Eksik uyarı bağlantısı')
    }
    this.#keycloak = keycloak
    this.#registry = registry
  }

  // Returns how many device keys were marked as forgotten.
  async forget(accessToken, sessionIds) {
    if (!Array.isArray(sessionIds) || sessionIds.length > 100 ||
        !sessionIds.every(id => typeof id === 'string' && id && id.length <= 128)) {
      throw new TypeError('Geçersiz oturum listesi')
    }
    const user = await this.#keycloak.accountOf(accessToken)
    if (!user) throw Object.assign(new Error('Giriş gerekli'), {code: 'FORBIDDEN'})
    const wanted = new Set(sessionIds)
    const keys = new Set()
    const max = 100
    for (let first = 0; wanted.size > 0 && first < 10000; first += max) {
      const events = await this.#keycloak.loginEvents({user, first, max})
      for (const event of events) {
        if (event?.userId !== user || !wanted.has(event.sessionId)) continue
        if (!plain(event.details?.user_agent, 200) && !plain(event.ipAddress, 64)) continue
        keys.add(await deviceKey(event))
      }
      if (events.length < max) break
    }
    const account = this.#keycloak.issuer + '\n' + user
    for (const key of keys) await this.#registry.forget(account, key)
    return keys.size
  }
}
