// Application-scoped sign-in failure and duration metrics.
// Separates failed sign-in counts and sign-in durations by clientId without recording
// usernames, email addresses, passwords, verification codes, session ids, user ids or tokens.
import {createHash} from 'node:crypto'

const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$/
const REALM = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/
const JWT_LIKE = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/

function checkClientId(clientId) {
  if (typeof clientId !== 'string' || !CLIENT_ID.test(clientId) || JWT_LIKE.test(clientId)) {
    throw new TypeError('Geçersiz uygulama kimliği')
  }
  return clientId
}

function checkDuration(durationMs) {
  if (durationMs === undefined) return undefined
  if (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0) {
    throw new TypeError('Geçersiz giriş süresi')
  }
  return durationMs
}

function extractEventDuration(event) {
  if (typeof event.durationMs === 'number' && Number.isFinite(event.durationMs) && event.durationMs >= 0) {
    return event.durationMs
  }
  if (typeof event.duration === 'number' && Number.isFinite(event.duration) && event.duration >= 0) {
    return event.duration
  }
  if (typeof event.startedAt === 'number' && typeof event.time === 'number' &&
      Number.isFinite(event.startedAt) && Number.isFinite(event.time) && event.time >= event.startedAt) {
    return event.time - event.startedAt
  }
  const raw = event.details?.duration_ms
  if (typeof raw === 'number' || (typeof raw === 'string' && raw.trim() !== '')) {
    const parsed = Number(raw)
    if (Number.isFinite(parsed) && parsed >= 0) return parsed
  }
  return undefined
}

const escapeLabel = value => value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')

function emptyCounters() {
  return {
    failures: 0,
    successes: 0,
    measured: 0,
    totalDurationMs: 0,
    minDurationMs: null,
    maxDurationMs: null,
    lastDurationMs: null,
  }
}

function viewOf(clientId, entry) {
  const attempts = entry.failures + entry.successes
  return Object.freeze({
    clientId,
    failures: entry.failures,
    successes: entry.successes,
    attempts,
    measuredAttempts: entry.measured,
    totalDurationMs: entry.totalDurationMs,
    averageDurationMs: entry.measured > 0 ? entry.totalDurationMs / entry.measured : null,
    minDurationMs: entry.minDurationMs,
    maxDurationMs: entry.maxDurationMs,
    lastDurationMs: entry.lastDurationMs,
  })
}

// Aggregates sign-in outcomes and durations strictly per application (clientId).
// Identity and credential fields are never read, stored or exported.
export class LoginMetrics {
  #apps = new Map()
  #seen = new Set()
  #remember
  #now

  constructor({now = () => Date.now(), remember = 10_000} = {}) {
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isInteger(remember) || remember < 1) throw new TypeError('Geçersiz bellek sınırı')
    this.#now = now
    this.#remember = remember
  }

  // Records a single sign-in outcome for one application. Extra fields on sample are ignored.
  record(sample) {
    if (!sample || typeof sample !== 'object') throw new TypeError('Geçersiz giriş ölçümü')
    const clientId = checkClientId(sample.clientId)
    let outcome = sample.outcome
    if (outcome === undefined && typeof sample.ok === 'boolean') {
      outcome = sample.ok ? 'success' : 'failure'
    }
    if (outcome !== 'failure' && outcome !== 'success') {
      throw new TypeError('Geçersiz giriş sonucu')
    }
    const durationMs = checkDuration(sample.durationMs)
    let entry = this.#apps.get(clientId)
    if (!entry) {
      entry = emptyCounters()
      this.#apps.set(clientId, entry)
    }
    if (outcome === 'failure') entry.failures++
    else entry.successes++
    if (durationMs !== undefined) {
      entry.measured++
      entry.totalDurationMs += durationMs
      entry.lastDurationMs = durationMs
      entry.minDurationMs = entry.minDurationMs === null ? durationMs : Math.min(entry.minDurationMs, durationMs)
      entry.maxDurationMs = entry.maxDurationMs === null ? durationMs : Math.max(entry.maxDurationMs, durationMs)
    }
    return viewOf(clientId, entry)
  }

  recordFailure(clientId, durationMs) {
    return this.record({clientId, outcome: 'failure', durationMs})
  }

  recordSuccess(clientId, durationMs) {
    return this.record({clientId, outcome: 'success', durationMs})
  }

  // Starts a monotonic/clock timer for one sign-in attempt on clientId. Settling twice is a no-op.
  startAttempt(clientId) {
    checkClientId(clientId)
    const startedAt = this.#now()
    let settled = false
    const finish = outcome => {
      if (settled) return this.forApp(clientId)
      settled = true
      const durationMs = Math.max(0, this.#now() - startedAt)
      return this.record({clientId, outcome, durationMs})
    }
    return Object.freeze({
      succeed: () => finish('success'),
      fail: () => finish('failure'),
    })
  }

  async measure(clientId, task) {
    if (typeof task !== 'function') throw new TypeError('Geçersiz giriş işlemi')
    const attempt = this.startAttempt(clientId)
    try {
      const result = await task()
      attempt.succeed()
      return result
    } catch (error) {
      attempt.fail()
      throw error
    }
  }

  // Consumes a Keycloak LOGIN or LOGIN_ERROR event. Usernames, credentials and session ids are dropped.
  handle(event) {
    if (!event || typeof event !== 'object') return false
    if (event.type !== 'LOGIN' && event.type !== 'LOGIN_ERROR') return false
    if (typeof event.clientId !== 'string' || !CLIENT_ID.test(event.clientId) || JWT_LIKE.test(event.clientId)) {
      return false
    }
    if (typeof event.id === 'string' && event.id) {
      const digest = createHash('sha256').update(event.id).digest('hex')
      if (this.#seen.has(digest)) return false
      this.#seen.add(digest)
      if (this.#seen.size > this.#remember) this.#seen.delete(this.#seen.values().next().value)
    }
    const failed = event.type === 'LOGIN_ERROR' || (typeof event.error === 'string' && event.error.length > 0)
    const durationMs = extractEventDuration(event)
    this.record({clientId: event.clientId, outcome: failed ? 'failure' : 'success', durationMs})
    return true
  }

  // Drains new events from a measurement source (for example KeycloakLoginMetricsSource).
  async collect(source) {
    const read = typeof source?.next === 'function'
      ? () => source.next()
      : (typeof source?.loginEvents === 'function' ? () => source.loginEvents() : null)
    if (!read) throw new TypeError('Geçersiz ölçüm kaynağı')
    const events = await read()
    if (!Array.isArray(events)) throw new Error('Ölçüm kaynağı okunamadı')
    let recorded = 0
    const ordered = [...events].sort((a, b) => (a?.time ?? 0) - (b?.time ?? 0))
    for (const event of ordered) {
      if (this.handle(event)) recorded++
      source.acknowledge?.(event?.time)
    }
    return recorded
  }

  drain(source) {
    return this.collect(source)
  }

  forApp(clientId) {
    checkClientId(clientId)
    return viewOf(clientId, this.#apps.get(clientId) ?? emptyCounters())
  }

  snapshot() {
    const out = {}
    for (const clientId of [...this.#apps.keys()].sort()) {
      out[clientId] = viewOf(clientId, this.#apps.get(clientId))
    }
    return Object.freeze(out)
  }

  // Prometheus text format carrying only the client_id label.
  toPrometheus() {
    const apps = [...this.#apps.keys()].sort()
    const lines = [
      '# TYPE idpass_login_failures_total counter',
      ...apps.map(id => `idpass_login_failures_total{client_id="${escapeLabel(id)}"} ${this.#apps.get(id).failures}`),
      '# TYPE idpass_login_successes_total counter',
      ...apps.map(id => `idpass_login_successes_total{client_id="${escapeLabel(id)}"} ${this.#apps.get(id).successes}`),
      '# TYPE idpass_login_duration_milliseconds summary',
      ...apps.flatMap(id => {
        const entry = this.#apps.get(id)
        const label = escapeLabel(id)
        return [
          `idpass_login_duration_milliseconds_sum{client_id="${label}"} ${entry.totalDurationMs}`,
          `idpass_login_duration_milliseconds_count{client_id="${label}"} ${entry.measured}`,
        ]
      }),
    ]
    return lines.join('\n') + '\n'
  }
}

// Reads LOGIN and LOGIN_ERROR events from the Keycloak 26 Admin REST API using a view-events token.
// Strips usernames, user ids, session ids, IP addresses and raw error texts at the boundary.
export class KeycloakLoginMetricsSource {
  #base
  #realm
  #token
  #fetch
  #since

  constructor({url, realm, token, fetch: fetcher = globalThis.fetch, since}) {
    if (typeof url !== 'string' || !url) throw new TypeError('Geçersiz Keycloak adresi')
    let base
    try { base = new URL(url) } catch { throw new TypeError('Geçersiz Keycloak adresi') }
    if (base.username || base.password || base.search || base.hash ||
        !(base.protocol === 'https:' || (base.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(base.hostname)))) {
      throw new TypeError('Geçersiz Keycloak adresi')
    }
    if (typeof realm !== 'string' || !REALM.test(realm) || realm === '.' || realm === '..') {
      throw new TypeError('Geçersiz kimlik alanı')
    }
    if (typeof token !== 'function' || typeof fetcher !== 'function') {
      throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (since !== undefined && (typeof since !== 'number' || !Number.isFinite(since) || since < 0)) {
      throw new TypeError('Geçersiz başlangıç zamanı')
    }
    this.#base = base.href.replace(/\/+$/, '')
    this.#realm = realm
    this.#token = token
    this.#fetch = fetcher
    this.#since = since
  }

  async next() {
    const endpoint = new URL(this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + '/events')
    endpoint.searchParams.append('type', 'LOGIN')
    endpoint.searchParams.append('type', 'LOGIN_ERROR')
    if (this.#since !== undefined) {
      endpoint.searchParams.set('dateFrom', new Date(this.#since).toISOString().slice(0, 10))
    }
    endpoint.searchParams.set('max', '100')
    const sanitized = []
    for (let first = 0; ; first += 100) {
      endpoint.searchParams.set('first', String(first))
      const response = await this.#fetch(endpoint.href, {
        redirect: 'error',
        credentials: 'omit',
        headers: {authorization: 'Bearer ' + await this.#token(), accept: 'application/json'},
      })
      if (!response?.ok) throw new Error('Kimlik olayları okunamadı')
      const page = await response.json()
      if (!Array.isArray(page)) throw new Error('Kimlik olayları okunamadı')
      for (const event of page) {
        if (!event || typeof event !== 'object') continue
        if (event.type !== 'LOGIN' && event.type !== 'LOGIN_ERROR') continue
        if (this.#since !== undefined && (!Number.isFinite(event.time) || event.time < this.#since)) continue
        if (typeof event.clientId !== 'string' || !CLIENT_ID.test(event.clientId) || JWT_LIKE.test(event.clientId)) {
          continue
        }
        const failed = event.type === 'LOGIN_ERROR' || (typeof event.error === 'string' && event.error.length > 0)
        const durationMs = extractEventDuration(event)
        sanitized.push(Object.freeze({
          ...(typeof event.id === 'string' && event.id ? {id: createHash('sha256').update(event.id).digest('hex')} : {}),
          ...(Number.isFinite(event.time) ? {time: event.time} : {}),
          type: failed ? 'LOGIN_ERROR' : 'LOGIN',
          clientId: event.clientId,
          ...(failed ? {error: 'login_failed'} : {}),
          ...(durationMs !== undefined ? {durationMs} : {}),
        }))
      }
      if (page.length < 100) return sanitized
    }
  }

  acknowledge(time) {
    if (Number.isFinite(time)) {
      this.#since = this.#since === undefined ? time : Math.max(this.#since, time)
    }
  }
}
