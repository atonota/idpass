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
  // Pass a trusted list of application IDs, never values from an incoming event.
  constructor({clients} = {}) {
    if (!Array.isArray(clients) || !clients.length) throw new TypeError('Uygulama listesi gerekli')
    for (const id of clients) this.#apps.set(checkClientId(id), emptyCounters())
  }

  // Feed LOGIN and LOGIN_ERROR events from the server's Keycloak event stream.
  handle(event) {
    if (event?.type !== 'LOGIN' && event?.type !== 'LOGIN_ERROR') return false
    const entry = this.#apps.get(event.clientId)
    if (!entry) return false
    if (typeof event.id === 'string' && event.id) {
      const digest = createHash('sha256').update(event.id).digest('hex')
      if (this.#seen.has(digest)) return false
      this.#seen.add(digest)
      if (this.#seen.size > 10_000) this.#seen.delete(this.#seen.values().next().value)
    }
    const durationMs = extractEventDuration(event)
    if (event.type === 'LOGIN_ERROR' || event.error) entry.failures++
    else entry.successes++
    if (durationMs !== undefined) {
      entry.measured++
      entry.totalDurationMs += durationMs
      entry.lastDurationMs = durationMs
      entry.minDurationMs = entry.minDurationMs === null ? durationMs : Math.min(entry.minDurationMs, durationMs)
      entry.maxDurationMs = entry.maxDurationMs === null ? durationMs : Math.max(entry.maxDurationMs, durationMs)
    }
    return true
  }

  // For a direct sign-in call use this instead of ingesting its Keycloak event.
  async measure(clientId, login) {
    if (!this.#apps.has(clientId) || typeof login !== 'function') throw new TypeError('Geçersiz giriş isteği')
    const start = performance.now()
    let type = 'LOGIN_ERROR'
    try {
      const result = await login()
      type = 'LOGIN'
      return result
    } finally {
      this.handle({clientId, type, durationMs: performance.now() - start})
    }
  }

  forApp(clientId) {
    const entry = this.#apps.get(clientId)
    if (!entry) throw new TypeError('Geçersiz uygulama kimliği')
    return viewOf(clientId, entry)
  }
}
