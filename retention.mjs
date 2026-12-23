// Retention for organization events. Runs as a server job next to Keycloak, never in the browser.
// Each organization has its own retention period in days. An event older than that period is removed.
// Events under a hold (koruma kararı) are never removed, even when they are expired.
// The job selects events by organization and date only. It never changes users or Keycloak settings.

const DAY = 24 * 60 * 60 * 1000
const MAX_DAYS = 3650
const ID = /^[\w.:\-]{1,255}$/

const validId = value => typeof value === 'string' && ID.test(value)
const validOrganization = value => typeof value === 'string' && value.length > 0 && value.length <= 255

// Keeps the organization events of idpass. A record holds only id, organization, type, time and application.
// It never keeps a password, a code, a session, an IP address or a user name.
// Another store may be passed to OrganizationEventRetention with the same two methods. They may return promises.
export class MemoryOrganizationEvents {
  #events = new Map()

  record(event) {
    if (!validId(event?.id) || !validOrganization(event.organization) || !Number.isFinite(event.time)) {
      throw new TypeError('Geçersiz kurum olayı')
    }
    this.#events.set(JSON.stringify([event.organization, event.id]), Object.freeze({
      id: event.id,
      organization: event.organization,
      type: typeof event.type === 'string' ? event.type : 'UNKNOWN',
      time: event.time,
      ...(validId(event.clientId) ? {clientId: event.clientId} : {}),
    }))
  }

  // Events of one organization older than the given time.
  older({organization, before}) {
    return [...this.#events.values()].filter(event => event.organization === organization && event.time < before)
  }

  // Removes only the listed events of this organization. Ids of another organization are ignored.
  remove({organization, ids}) {
    let count = 0
    for (const id of ids) {
      if (validId(id) && this.#events.delete(JSON.stringify([organization, id]))) count++
    }
    return count
  }

  list() { return [...this.#events.values()] }
}

// Keeps holds. A hold names an organization and protects listed events, a date range, or both.
// Example: {organization: 'kurum-a', events: ['olay-1']} or {organization: 'kurum-a', from, until}.
export class MemoryRetentionHolds {
  #holds = []

  add(hold) {
    if (!validOrganization(hold?.organization)) throw new TypeError('Geçersiz koruma kararı')
    const events = hold.events ?? []
    if (!Array.isArray(events) || !events.every(validId)) throw new TypeError('Geçersiz koruma kararı')
    const range = hold.from !== undefined || hold.until !== undefined
    if (range && !(Number.isFinite(hold.from) && Number.isFinite(hold.until) && hold.from <= hold.until)) {
      throw new TypeError('Geçersiz koruma aralığı')
    }
    if (!events.length && !range) throw new TypeError('Koruma kararı boş')
    this.#holds.push(Object.freeze({
      organization: hold.organization,
      events: Object.freeze([...events]),
      ...(range ? {from: hold.from, until: hold.until} : {}),
    }))
  }

  active(organization) { return this.#holds.filter(hold => hold.organization === organization) }
}

const isHeld = (holds, event) => holds.some(hold =>
  hold.organization === event.organization && (
    (Array.isArray(hold.events) && hold.events.includes(event.id)) ||
    (Number.isFinite(hold.from) && Number.isFinite(hold.until) && event.time >= hold.from && event.time <= hold.until)))

export class OrganizationEventRetention {
  #events
  #holds
  #policies
  #now

  // policies: {organization: days}. An organization without a rule keeps all its events.
  constructor({events, holds, policies, now = Date.now}) {
    if (typeof events?.older !== 'function' || typeof events?.remove !== 'function') throw new TypeError('Eksik olay deposu')
    if (typeof holds?.active !== 'function') throw new TypeError('Eksik koruma kararları')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (!policies || typeof policies !== 'object') throw new TypeError('Eksik saklama kuralı')
    const entries = Object.entries(policies)
    for (const [organization, days] of entries) {
      if (!validOrganization(organization) || !Number.isInteger(days) || days < 1 || days > MAX_DAYS) {
        throw new TypeError('Geçersiz saklama süresi')
      }
    }
    this.#events = events
    this.#holds = holds
    this.#policies = Object.freeze(entries.map(([organization, days]) => Object.freeze({organization, days})))
    this.#now = now
  }

  // Returns one entry per organization: {organization, cutoff, removed, held}.
  // The holds of an organization are read before its events. If they cannot be read, the job stops.
  async apply() {
    const now = this.#now()
    if (!Number.isFinite(now)) throw new TypeError('Geçersiz saat')
    const report = []
    for (const {organization, days} of this.#policies) {
      const before = now - days * DAY
      const holds = await this.#holds.active(organization)
      if (!Array.isArray(holds)) throw new TypeError('Koruma kararları okunamadı')
      const expired = (await this.#events.older({organization, before}))
        // Check the store's answer again. A wrong filter must not remove another organization's event.
        .filter(event => event?.organization === organization && validId(event.id) &&
          Number.isFinite(event.time) && event.time < before)
      const held = expired.filter(event => isHeld(holds, event)).map(event => event.id)
      const removed = expired.filter(event => !isHeld(holds, event)).map(event => event.id)
      if (removed.length) await this.#events.remove({organization, ids: removed})
      report.push({organization, cutoff: new Date(before).toISOString(), removed, held})
    }
    return report
  }
}
