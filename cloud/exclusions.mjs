// Separates the free events from the sign-ins that may count toward usage.
// Only a successful, human LOGIN event that Keycloak reported in the live environment gives a candidate.
// Everything else is free: failed sign-ins, attack traffic, token refreshes, service accounts,
// impersonation and every trial environment.
// The environment comes from the server's own setting. A price, a "billable" flag or an environment
// that arrives with the event is never read.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')
// Explicit lists. An unknown environment or event type never counts.
const ENVIRONMENTS = new Set(['production', 'staging', 'development', 'test'])
const LIVE = 'production'
// LOGIN is the event of an interactive user sign-in. CLIENT_LOGIN is a service account,
// REFRESH_TOKEN is a background refresh and CODE_TO_TOKEN is the second half of the same LOGIN.
const COUNTED_TYPES = new Set(['LOGIN'])

function segment(value) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error('Geçersiz olay')
  return value
}

const excluded = reason => Object.freeze({status: 'excluded', reason})

// Server side filter for Keycloak 26 user events. The server reads them from Keycloak itself,
// for example from the Admin REST events endpoint or an event listener. Events from a client are not accepted here.
//
// environment is the deployment setting of this server: production, staging, development or test.
// realmId is the internal id of the realm whose events this server receives.
export class UsageExclusions {
  #live
  #realmId

  constructor({environment, realmId} = {}) {
    if (typeof environment !== 'string' || !ENVIRONMENTS.has(environment)) throw new TypeError('Geçersiz ortam')
    if (typeof realmId !== 'string' || !SEGMENT.test(realmId) || realmId === '.' || realmId === '..') {
      throw new TypeError('Geçersiz kimlik alanı')
    }
    this.#live = environment === LIVE
    this.#realmId = realmId
  }

  // {status: 'candidate', candidate: {realmId, clientId, userId, time}} or {status: 'excluded', reason}.
  // A broken event throws. It is never read as a candidate.
  classify(event) {
    if (!event || typeof event !== 'object' || Array.isArray(event) ||
        typeof event.type !== 'string' || event.type === '' || event.realmId !== this.#realmId) {
      throw new Error('Geçersiz olay')
    }
    const time = event.time
    if (!Number.isSafeInteger(time) || time <= 0 || time > MAX_MS) throw new Error('Geçersiz olay')

    if (!this.#live) return excluded('not-live')
    // Keycloak names failures with _ERROR and fills error. Brute force lockouts arrive the same way.
    if ((event.error !== undefined && event.error !== null) || event.type.endsWith('_ERROR')) return excluded('failed')
    if (!COUNTED_TYPES.has(event.type)) return excluded('not-login')

    const userId = segment(event.userId)
    const clientId = segment(event.clientId)
    const details = event.details
    if (details !== undefined && details !== null && (typeof details !== 'object' || Array.isArray(details))) {
      throw new Error('Geçersiz olay')
    }
    // An administrator who signs in as the user is not the user coming back.
    if (details && (Object.hasOwn(details, 'impersonator') || Object.hasOwn(details, 'impersonator_id'))) {
      return excluded('impersonated')
    }
    return Object.freeze({status: 'candidate', candidate: Object.freeze({realmId: this.#realmId, clientId, userId, time})})
  }

  // Pass RetainedReturns and MonthlyUniqueUsers for the same server realm.
  async measure(event, {retention, monthly}) {
    const result = this.classify(event)
    if (result.status !== 'candidate') return result
    const {candidate} = result
    const eligibility = await retention.evaluate({...candidate, type: 'LOGIN'})
    if (eligibility.subject !== candidate.userId) throw new Error('Hesap eşleşmedi')
    if (eligibility.status === 'free') return eligibility
    if (eligibility.status !== 'countable') throw new Error('Geçersiz sayım kararı')
    return monthly.record(candidate)
  }

  // The candidates of one batch. One broken event rejects the whole batch.
  candidates(events) {
    if (!Array.isArray(events)) throw new TypeError('Geçersiz olay listesi')
    const found = []
    for (const event of events) {
      const result = this.classify(event)
      if (result.status === 'candidate') found.push(result.candidate)
    }
    return Object.freeze(found)
  }
}
