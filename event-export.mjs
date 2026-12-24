// Sends identity events to each organization's own system. Runs as a server job next to Keycloak,
// never in the browser. Keycloak records the events. This module reads them through the admin API.
// Each organization subscribes to some event types and names one HTTPS address.
// An organization receives only a summary of its own members' events of the subscribed types.
// A summary row holds only id, type, time, application and result. It never carries a password,
// a code, a session id, an IP address, a user name, a user id or a token.
// The job reads users and events only. It never changes users or Keycloak settings.

const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const TYPE = /^[A-Z_]{1,64}$/
const ID = /^[\w.:\-]{1,255}$/
const APPLICATION = /^[\w.:\-]{1,255}$/
const PAGE_SIZE = 100
const MAX_PAGES = 50
const MAX_TOKEN = 4096

const nonEmpty = value => typeof value === 'string' && value !== ''

const tenantOf = user => {
  const value = user?.attributes?.idp_tenant
  if (Array.isArray(value) && value.length !== 1) return null
  const tenant = Array.isArray(value) ? value[0] : value
  return typeof tenant === 'string' && ORGANIZATION.test(tenant) ? tenant : null
}

function trustedEndpoint(raw) {
  let url
  try {
    url = new URL(raw)
  } catch {
    throw new TypeError('Geçersiz kurum adresi')
  }
  if (url.username || url.password || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz kurum adresi')
  }
  return url.href
}

// Posts one organization's summary as JSON. The organization's own token, if any, is read for each request.
export class HttpOrganizationSink {
  #fetch

  constructor({fetch = globalThis.fetch} = {}) {
    if (typeof fetch !== 'function') throw new TypeError('Eksik gönderim bağlantısı')
    this.#fetch = fetch
  }

  async deliver({endpoint, token, summary}) {
    const headers = {'content-type': 'application/json; charset=utf-8', accept: 'application/json'}
    if (token) {
      const value = await token()
      if (!nonEmpty(value) || value.length > MAX_TOKEN || /[\s\u0000-\u001f\u007f]/.test(value)) {
        throw new Error('Kurum yetkisi alınamadı')
      }
      headers.authorization = 'Bearer ' + value
    }
    const response = await this.#fetch(endpoint, {
      method: 'POST', headers, redirect: 'error', credentials: 'omit', body: JSON.stringify(summary),
    })
    if (!response?.ok) throw new Error('Kurum sistemi yanıt vermedi: ' + (response?.status ?? 'yanıt yok'))
  }
}

// subscriptions: {'<organization>': {types: ['LOGIN', 'LOGIN_ERROR'], endpoint: 'https://...', token?: async () => '...'}}
// enterprises: optional EnterpriseRegistry. When an event names an enterprise provider, its fixed
// organization must match the member's organization. Otherwise the event goes nowhere.
export class OrganizationEventExport {
  #keycloak
  #sink
  #enterprises
  #subscriptions
  #types

  constructor({keycloak, subscriptions, sink = new HttpOrganizationSink(), enterprises}) {
    for (const method of ['events', 'user']) {
      if (typeof keycloak?.[method] !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (typeof sink?.deliver !== 'function') throw new TypeError('Eksik gönderim bağlantısı')
    if (enterprises !== undefined && typeof enterprises?.organizationOf !== 'function') throw new TypeError('Geçersiz kurum kaydı')
    if (!subscriptions || typeof subscriptions !== 'object' || Array.isArray(subscriptions)) throw new TypeError('Eksik abonelik')
    const list = []
    const endpoints = new Set()
    for (const [organization, subscription] of Object.entries(subscriptions)) {
      if (!ORGANIZATION.test(organization)) throw new TypeError('Geçersiz kurum')
      const types = subscription?.types
      if (!Array.isArray(types) || !types.length || !types.every(type => typeof type === 'string' && TYPE.test(type))) {
        throw new TypeError('Geçersiz olay türü')
      }
      const endpoint = trustedEndpoint(subscription.endpoint)
      // One address serves one organization. Otherwise a summary could reach the wrong organization.
      if (endpoints.has(endpoint)) throw new TypeError('Aynı adres birden çok kuruma kayıtlı')
      endpoints.add(endpoint)
      if (subscription.token !== undefined && typeof subscription.token !== 'function') throw new TypeError('Geçersiz kurum yetkisi')
      list.push(Object.freeze({
        organization, endpoint, token: subscription.token, types: Object.freeze([...new Set(types)].sort()),
      }))
    }
    this.#keycloak = keycloak
    this.#sink = sink
    this.#enterprises = enterprises
    this.#subscriptions = Object.freeze(list)
    this.#types = [...new Set(list.flatMap(entry => entry.types))].sort()
  }

  // Exports the events with from <= time < to. Returns one entry per subscribed organization:
  // {organization, sent, events, error?}. A failed delivery never moves its summary to another organization.
  // A retry sends only the matching event to its verified organization. No match means no request.
  async run({from, to, retry}) {
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to ||
        !Number.isFinite(new Date(from).getTime()) || !Number.isFinite(new Date(to).getTime())) {
      throw new TypeError('Geçersiz zaman aralığı')
    }
    if (retry !== undefined && (!nonEmpty(retry?.organization) || !ORGANIZATION.test(retry.organization) ||
        !nonEmpty(retry.eventId) || !ID.test(retry.eventId))) {
      throw new TypeError('Geçersiz kurum veya olay kimliği')
    }
    const rows = new Map(this.#subscriptions.map(entry => [entry.organization, []]))
    if (this.#types.length) await this.#collect({from, to, rows})

    const report = []
    for (const subscription of this.#subscriptions) {
      const {organization, endpoint, token} = subscription
      if (retry && retry.organization !== organization) continue
      const candidates = rows.get(organization)
      const events = retry ? candidates.filter(event => event.id === retry.eventId) : candidates
      if (retry && !events.length) continue
      events.sort((a, b) => a.time.localeCompare(b.time) || a.id.localeCompare(b.id))
      const counts = Object.fromEntries(subscription.types.map(type => [type, 0]))
      for (const event of events) counts[event.type]++
      const summary = {
        organization,
        from: new Date(from).toISOString(),
        to: new Date(to).toISOString(),
        counts,
        events,
      }
      try {
        await this.#sink.deliver({organization, endpoint, token, summary})
        report.push({organization, sent: true, events: events.length})
      } catch {
        // The error text may come from the organization's system. Only a fixed message is reported.
        report.push({organization, sent: false, events: events.length, error: 'Gönderilemedi'})
      }
    }
    return report
  }

  async #collect({from, to, rows}) {
    const wanted = new Map(this.#subscriptions.map(entry => [entry.organization, new Set(entry.types)]))
    const members = new Map()
    const organizationOf = userId => {
      if (!nonEmpty(userId)) return Promise.resolve(null)
      if (!members.has(userId)) {
        members.set(userId, Promise.resolve(this.#keycloak.user(userId)).then(user =>
          user?.id === userId ? tenantOf(user) : null, () => null))
      }
      return members.get(userId)
    }
    const seen = new Set()
    // The server may return fewer events than asked. Read on until a page is empty.
    let first = 0
    for (let page = 0; page < MAX_PAGES; page++) {
      const events = await this.#keycloak.events({types: this.#types, first, max: PAGE_SIZE, dateFrom: from, dateTo: to})
      if (!Array.isArray(events) || events.length === 0) break
      first += events.length
      for (const event of events) {
        // Check the server's answer again. A wrong filter must not add another type or time.
        if (!nonEmpty(event?.id) || !ID.test(event.id) || seen.has(event.id)) continue
        if (!TYPE.test(event.type ?? '') || !Number.isFinite(event.time) || event.time < from || event.time >= to) continue
        seen.add(event.id)
        const organization = await organizationOf(event.userId)
        if (!organization || !wanted.get(organization)?.has(event.type)) continue
        if (!this.#agrees(event, organization)) continue
        rows.get(organization).push(Object.freeze({
          id: event.id,
          type: event.type,
          time: new Date(event.time).toISOString(),
          application: nonEmpty(event.clientId) && APPLICATION.test(event.clientId) ? event.clientId : 'Bilinmeyen uygulama',
          result: event.error ? 'failure' : 'success',
        }))
      }
    }
  }

  // Membership can change. Require evidence from the time of the event as well.
  #agrees(event, organization) {
    const details = event.details
    if (!details || typeof details !== 'object' || Array.isArray(details)) return false
    const claimed = details.idp_tenant
    if (claimed !== undefined && claimed !== organization) return false
    const provider = details.identity_provider
    if (provider === undefined) return claimed === organization
    return nonEmpty(provider) && this.#enterprises?.organizationOf(provider) === organization
  }
}
