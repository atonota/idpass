import {accountOrigin} from '../account-origin.mjs'
// Decides whether a successful return of a user makes the account countable for a month.
// A return in the first 24 hours after registration is free.
// Keycloak holds the registration time. The event never supplies it.
// Every time is UTC epoch milliseconds, so a local time zone can never shorten the first day.

export const FIRST_DAY_MS = 24 * 60 * 60 * 1000
const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
// The clocks of Keycloak and this server may differ by this much.
const CLOCK_SKEW_MS = 60_000
// Only a sign-in the user made counts as activity. A background token refresh is not a return.
const ACTIVITY = new Set(['LOGIN'])

function cleanSegment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

function epoch(value, message) {
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_MS) throw new Error(message)
  return value
}

export function utcMonth(ms) {
  return new Date(epoch(ms, 'Geçersiz olay zamanı')).toISOString().slice(0, 7)
}

// The rule itself. Both times are trusted UTC epoch milliseconds.
export function isCountableReturn({registeredAt, returnedAt} = {}) {
  epoch(registeredAt, 'Geçersiz kayıt zamanı')
  epoch(returnedAt, 'Geçersiz olay zamanı')
  if (returnedAt < registeredAt) throw new Error('Geçersiz olay zamanı')
  return returnedAt - registeredAt >= FIRST_DAY_MS
}

// Server side check of one Keycloak user event.
//
// realmId is the internal id of the realm whose events this server receives.
// readRegisteredAt({subject}) is the server's trusted Keycloak read. It resolves to the createdTimestamp
// of the user in epoch milliseconds, or null when the user does not exist. KeycloakRegistrations provides it.
//
// evaluate(event) takes an event the server received from Keycloak itself: {type, realmId, userId, time, error}.
// It returns {status: 'countable', subject, month} or {status: 'free', reason, subject}.
// Any other field of the event, such as a claimed registration time or price, is ignored.
export class RetainedReturns {
  #realmId
  #read
  #now

  constructor({realmId, readRegisteredAt, now = () => Date.now()} = {}) {
    this.#realmId = cleanSegment(realmId, 'Geçersiz kimlik alanı')
    if (typeof readRegisteredAt !== 'function') throw new TypeError('Geçersiz kayıt okuyucu')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#read = readRegisteredAt
    this.#now = now
  }

  async evaluate(event) {
    if (!event || typeof event !== 'object' || typeof event.type !== 'string' || event.realmId !== this.#realmId) {
      throw new Error('Geçersiz olay')
    }
    let subject
    try {
      subject = cleanSegment(event.userId, 'Geçersiz olay')
    } catch {
      throw new Error('Geçersiz olay')
    }
    const time = epoch(event.time, 'Geçersiz olay zamanı')
    const now = epoch(this.#now(), 'Geçersiz saat')
    if (time > now + CLOCK_SKEW_MS) throw new Error('Geçersiz olay zamanı')

    const failed = event.error !== undefined && event.error !== null
    if (!ACTIVITY.has(event.type) || failed) return Object.freeze({status: 'free', reason: 'not-activity', subject})

    let registeredAt
    try {
      registeredAt = await this.#read(Object.freeze({subject}))
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (registeredAt === null) throw new Error('Kullanıcı bulunamadı')
    epoch(registeredAt, 'Geçersiz kullanıcı yanıtı')

    if (!isCountableReturn({registeredAt, returnedAt: time})) {
      return Object.freeze({status: 'free', reason: 'first-day', subject})
    }
    return Object.freeze({status: 'countable', subject, month: utcMonth(time)})
  }
}

// Keycloak 26 Admin REST reader for the registration time.
// token() resolves to a service account token that may view users. Nothing here stores it.
export class KeycloakRegistrations {
  #base
  #realm
  #token
  #fetch

  constructor({url, realm, token, fetch: fetchImpl = globalThis.fetch} = {}) {
    try {
      this.#base = accountOrigin({authServerUrl: url, realm})
    } catch {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    this.#realm = cleanSegment(realm, 'Geçersiz kimlik alanı')
    if (typeof token !== 'function') throw new TypeError('Geçersiz erişim anahtarı sağlayıcı')
    if (typeof fetchImpl !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    this.#token = token
    this.#fetch = fetchImpl
  }

  // The createdTimestamp of the user in epoch milliseconds, or null when the user does not exist.
  async registeredAt({subject, signal} = {}) {
    cleanSegment(subject, 'Geçersiz kullanıcı numarası')
    const bearer = await this.#token()
    if (typeof bearer !== 'string' || bearer.trim() === '' || /[\s\x00-\x1f\x7f]/.test(bearer)) {
      throw new Error('Kimlik sağlayıcı yetkisi alınamadı')
    }
    let response
    try {
      response = await this.#fetch(`${this.#base}/admin/realms/${encodeURIComponent(this.#realm)}/users/${encodeURIComponent(subject)}`, {
        method: 'GET',
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        signal,
        headers: {authorization: `Bearer ${bearer}`, accept: 'application/json'},
      })
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (response?.status === 401 || response?.status === 403) throw new Error('Kimlik sağlayıcı izin vermedi')
    if (response?.status === 404) return null
    if (!response?.ok) throw new Error('Kimlik sağlayıcı yanıt vermedi')
    let user
    try {
      user = await response.json()
    } catch {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    if (!user || typeof user !== 'object' || user.id !== subject) throw new Error('Geçersiz kullanıcı yanıtı')
    return epoch(user.createdTimestamp, 'Geçersiz kullanıcı yanıtı')
  }
}
