// Counts sign-in starts separately for each application (Keycloak client).
// One application at its limit never blocks another one. Only start times are kept,
// never an account, password, code or token. The counter lives in shared storage when
// one is given, so every tab of the same application sees the same count.
export class LoginLimit {
  static DEFAULT = Object.freeze({max: 10, windowSeconds: 60})
  static PREFIX = 'idpass.login-limit.'
  #max
  #window
  #storage
  #now
  #memory = new Map()
  #pending = new Map()

  constructor({max = LoginLimit.DEFAULT.max, windowSeconds = LoginLimit.DEFAULT.windowSeconds} = {}, {storage, now} = {}) {
    if (!Number.isInteger(max) || max < 1 || !Number.isFinite(windowSeconds) || windowSeconds <= 0) {
      throw new TypeError('Geçersiz giriş sınırı')
    }
    this.#max = max
    this.#window = windowSeconds * 1000
    this.#storage = storage
    this.#now = typeof now === 'function' ? now : () => Date.now()
  }

  get max() { return this.#max }

  // Application key: server, realm and client id. Two clients never share a counter.
  static keyFor({authServerUrl, realm, clientId} = {}) {
    if (typeof clientId !== 'string' || !clientId) throw new TypeError('Geçersiz istemci')
    return JSON.stringify([String(authServerUrl ?? ''), String(realm ?? ''), clientId])
  }

  #slot(key) {
    if (typeof key !== 'string' || !key || key.length > 512) {
      throw new TypeError('Geçersiz istemci anahtarı')
    }
    return LoginLimit.PREFIX + key
  }

  // Shared storage wins, so every page of the application reads the same count.
  // Memory is used when no storage is given or it cannot be read.
  // Starts at the same millisecond stay separate entries.
  #recent(slot, now) {
    let list = this.#memory.get(slot) ?? []
    let raw = null
    try { raw = this.#storage?.getItem(slot) ?? null } catch {}
    if (raw !== null) {
      try {
        const parsed = JSON.parse(raw)
        if (Array.isArray(parsed)) list = parsed.filter(Number.isFinite).concat(this.#pending.get(slot) ?? [])
      } catch {}
    }
    return list.filter(time => time > now - this.#window && time <= now).sort((a, b) => a - b)
  }

  #wait(recent, now) {
    return Math.max(1, Math.ceil((recent[0] + this.#window - now) / 1000))
  }

  // Reads the state of one application without counting a new start.
  status(key) {
    const now = this.#now()
    const recent = this.#recent(this.#slot(key), now)
    const remaining = Math.max(0, this.#max - recent.length)
    return remaining > 0 ? {allowed: true, remaining} : {allowed: false, remaining: 0, retryAfter: this.#wait(recent, now)}
  }

  // Counts one sign-in start. Over the limit nothing is counted and the wait is returned.
  take(key) {
    const slot = this.#slot(key)
    const now = this.#now()
    const recent = this.#recent(slot, now)
    if (recent.length >= this.#max) return {allowed: false, remaining: 0, retryAfter: this.#wait(recent, now)}
    recent.push(now)
    this.#memory.set(slot, recent)
    try {
      this.#storage?.setItem(slot, JSON.stringify(recent))
      this.#pending.delete(slot)
    } catch {
      // Keep local starts separate so a later read can include other tabs too.
      const pending = (this.#pending.get(slot) ?? []).filter(time => time > now - this.#window && time <= now)
      this.#pending.set(slot, [...pending, now])
    }
    return {allowed: true, remaining: this.#max - recent.length}
  }
}
