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
  #deliveries = []

  deliveries(organization) {
    return structuredClone(this.#deliveries.filter(entry => entry.organization === organization))
  }

  // Snapshot, deletion and receipt must share a transaction in a durable store.
  closeContract(options) {
    return this.prepareContract(options).commit()
  }

  // Prepare the receipt without deleting anything while a durable store stages its write.
  prepareContract({organization, days, holds, now}) {
    if (!validOrganization(organization) || !Number.isInteger(days) || days < 1 || days > MAX_DAYS ||
        !Number.isSafeInteger(now) || !(holds instanceof MemoryRetentionHolds)) {
      throw new TypeError('Geçersiz teslim isteği')
    }
    const records = this.list().filter(event => event.organization === organization)
    const active = holds.active(organization)
    const retained = []
    const ids = []
    for (const event of records) {
      const protections = active.filter(hold => isHeld([hold], event))
      const remaining = event.time + days * DAY - now
      if (remaining < 0 && !protections.length) {
        ids.push(event.id)
        continue
      }
      // A hold without a deadline has no known release date.
      const remainingMs = protections.some(hold => hold.retainUntil === undefined) ? null :
        protections.reduce((ms, hold) => Math.max(ms, hold.retainUntil - now), Math.max(0, remaining))
      retained.push({id: event.id, remainingMs})
    }
    const before = now - days * DAY
    if (!Number.isFinite(new Date(before).getTime())) throw new TypeError('Geçersiz silme isteği')
    const delivery = {organization, exportedAt: now, count: records.length, removed: ids, retained}
    let committed = false
    const commit = (publish = () => {}) => {
      // Check immutable snapshots again after any asynchronous I/O. No await between
      // this check, durable publication and deletion. A changed snapshot must be retried.
      const unchanged = (a, b) => a.length === b.length && a.every((value, i) => value === b[i])
      if (committed || !unchanged(records, this.list().filter(event => event.organization === organization)) ||
          !unchanged(active, holds.active(organization))) {
        throw new Error('Kurum kayıtları değişti. Yeniden deneyin.')
      }
      publish()
      committed = true
      this.removeExpired({organization, before, ids, holds})
      this.#deliveries.push(structuredClone(delivery))
      return {records, delivery}
    }
    return {delivery: structuredClone(delivery), commit}
  }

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

  // Recheck the live hold and timestamp in the same synchronous operation as deletion.
  // Durable adapters must implement this operation in one transaction with the hold store.
  removeExpired({organization, before, ids, holds}) {
    if (!validOrganization(organization) || !Number.isFinite(before) || !Number.isFinite(new Date(before).getTime()) ||
        !Array.isArray(ids) || !ids.every(validId)) throw new TypeError('Geçersiz silme isteği')
    if (!(holds instanceof MemoryRetentionHolds)) throw new TypeError('Ortak koruma deposu gerekli')
    const current = holds.active(organization)
    if (!Array.isArray(current)) throw new TypeError('Koruma kararları okunamadı')
    const removed = []
    const held = []
    for (const id of ids) {
      const key = JSON.stringify([organization, id])
      const event = this.#events.get(key)
      if (!event || event.time >= before) continue
      if (isHeld(current, event)) held.push(id)
      else if (this.#events.delete(key)) removed.push(id)
    }
    return {removed, held}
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
    if (hold.retainUntil !== undefined && !Number.isSafeInteger(hold.retainUntil)) {
      throw new TypeError('Geçersiz zorunlu saklama tarihi')
    }
    this.#holds.push(Object.freeze({
      ...(hold.retainUntil === undefined ? {} : {retainUntil: hold.retainUntil}),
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
    if (typeof events?.older !== 'function' || typeof events?.removeExpired !== 'function') throw new TypeError('Eksik olay deposu')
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
      const cutoff = new Date(before).toISOString()
      const holds = await this.#holds.active(organization)
      if (!Array.isArray(holds)) throw new TypeError('Koruma kararları okunamadı')
      const expired = (await this.#events.older({organization, before}))
        // Check the store's answer again. A wrong filter must not remove another organization's event.
        .filter(event => event?.organization === organization && validId(event.id) &&
          Number.isFinite(event.time) && event.time < before)
      const {removed, held} = await this.#events.removeExpired({
        organization, before, ids: expired.map(event => event.id), holds: this.#holds,
      })
      report.push({organization, cutoff, removed, held})
    }
    return report
  }
}
