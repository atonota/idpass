// Tracks sign-in answers per identity provider and pauses only the provider that keeps failing.
// The other providers stay usable. A paused provider gets no request until its pause ends.
// After the pause one trial request goes out. Success reopens the provider. Failure pauses it again.
// Only counts and times are kept. Tokens, codes and provider texts are never stored.

const ALIAS = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const KEY = 'idpass:provider-outages'

export class ProviderOutages {
  #threshold
  #pause
  #now
  #storage
  #entries = new Map()
  #trials = new Map()

  // threshold: failures in a row that pause a provider. pause: milliseconds the provider stays paused.
  // storage keeps the pause across the Keycloak redirect, for example sessionStorage.
  constructor({threshold = 3, pause = 60000, now, storage} = {}) {
    if (!Number.isInteger(threshold) || threshold < 1) throw new TypeError('Geçersiz kesinti eşiği')
    if (!Number.isFinite(pause) || pause <= 0) throw new TypeError('Geçersiz bekleme süresi')
    if (now !== undefined && typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (storage !== undefined && !(storage && ['getItem', 'setItem'].every(key => typeof storage[key] === 'function'))) {
      throw new TypeError('Geçersiz saklama alanı')
    }
    this.#threshold = threshold
    this.#pause = pause
    this.#now = now ?? (() => Date.now())
    this.#storage = storage
    this.#load()
  }

  #load() {
    if (!this.#storage) return
    let saved
    try { saved = JSON.parse(this.#storage.getItem(KEY) ?? '{}') } catch { return }
    if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return
    for (const [alias, item] of Object.entries(saved)) {
      if (!ALIAS.test(alias) || !item || typeof item !== 'object') continue
      const count = value => Number.isInteger(value) && value >= 0 ? value : 0
      const until = Number.isFinite(item.until) && item.until > 0 ? item.until : 0
      this.#entries.set(alias, {successes: count(item.successes), failures: count(item.failures), until})
    }
  }

  #save() {
    if (!this.#storage) return
    try { this.#storage.setItem(KEY, JSON.stringify(Object.fromEntries(this.#entries))) } catch {}
  }

  #entry(alias) {
    if (typeof alias !== 'string' || !ALIAS.test(alias)) throw new TypeError('Geçersiz sağlayıcı')
    let entry = this.#entries.get(alias)
    if (!entry) this.#entries.set(alias, entry = {successes: 0, failures: 0, until: 0})
    return entry
  }

  // 'paused' while the pause runs, otherwise 'up'. Does not use up the trial request.
  status(alias) {
    const entry = this.#entries.get(alias)
    return entry && entry.until > this.#now() ? 'paused' : 'up'
  }

  // True when a request may go to the provider now. After a pause only one trial request is allowed.
  allows(alias) {
    const entry = this.#entry(alias)
    if (!entry.until) return true
    const now = this.#now(), trial = this.#trials.get(alias)
    // A trial with no answer for a whole pause is dropped, so the provider is not shut for good.
    if (entry.until > now || (trial !== undefined && now - trial < this.#pause)) return false
    this.#trials.set(alias, now)
    return true
  }

  record(alias, ok) {
    const entry = this.#entry(alias)
    const trial = this.#trials.delete(alias)
    if (ok) {
      entry.successes++
      entry.failures = 0
      entry.until = 0
    } else {
      entry.failures++
      if (trial || entry.failures >= this.#threshold) entry.until = this.#now() + this.#pause
    }
    this.#save()
  }

  // Measured answers per provider, for a status screen or a log line.
  report() {
    return Object.freeze([...this.#entries].map(([alias, entry]) => Object.freeze({
      alias,
      status: this.status(alias),
      successes: entry.successes,
      failures: entry.failures,
      ...(this.status(alias) === 'paused' ? {retryAt: entry.until} : {}),
    })))
  }
}
