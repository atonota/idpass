// Security summary for an organization admin. Runs on a server next to Keycloak, never in the browser.
// The summary counts failed sign-ins of the admin's own organization, one total per day.
// Keycloak checks the admin's access token through token introspection. No token is read locally.
// The admin, the organization and the application always come from Keycloak, never from the request.
// An optional organization audit adds administrator IDs and setting names, never setting values.
// The answer never carries a user name,
// an email address, an IP address, a session id, a password, a code or a token.
import {KeycloakAdmin} from '../alerts.mjs'
import {ORG_ADMIN_ROLE, ORG_ADMIN_UNTIL} from '../org-admin.mjs'

const ORGANIZATION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const CLIENT_ID = /^[\w.:\-]{1,255}$/
const EVENT_ID = /^[\w.:\-]{1,255}$/
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/
const CONTROL = /[\u0000-\u001f\u007f]/
const DAY_MS = 86_400_000
const PAGE_SIZE = 100
const MAX_PAGES = 50
const MAX_TOKEN = 8192

const nonEmpty = value => typeof value === 'string' && value !== ''

const auditLabel = value => nonEmpty(value) && value.trim() !== '' && !CONTROL.test(value)

const tenantOf = user => {
  const value = user?.attributes?.idp_tenant
  if (Array.isArray(value) && value.length !== 1) return null
  const tenant = Array.isArray(value) ? value[0] : value
  return typeof tenant === 'string' && ORGANIZATION.test(tenant) ? tenant : null
}

// Reads a strict UTC instant. Returns NaN when the value is missing or unclear.
// A day that does not exist, such as 30 February, must not roll over to another day.
export function instantOf(value) {
  if (typeof value !== 'string' || !INSTANT.test(value)) return NaN
  const ms = Date.parse(value)
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== value.slice(0, 19)) return NaN
  return ms
}

// Returns the end of the admin right in milliseconds, or undefined when it is missing or unclear.
const untilOf = user => {
  const raw = user?.attributes?.[ORG_ADMIN_UNTIL]
  const list = raw === undefined || raw === null ? [] : [raw].flat()
  if (list.length !== 1) return undefined
  const ms = instantOf(list[0])
  return Number.isFinite(ms) ? ms : undefined
}

function trustedIssuer(raw) {
  let url
  try { url = new URL(raw) } catch { throw new TypeError('Geçersiz Keycloak adresi') }
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz Keycloak adresi')
  }
  return url.href.replace(/\/+$/, '')
}

// Asks Keycloak whether an access token is still valid (RFC 7662 token introspection).
// The report server signs in to Keycloak as its own confidential client. The client function
// returns {id, secret} for each request, so the secret is not kept in this object.
export class KeycloakTokenIntrospection {
  #issuer
  #client
  #fetch
  #now

  constructor({issuer, client, fetch = globalThis.fetch, now = Date.now}) {
    if (typeof client !== 'function' || typeof fetch !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#issuer = trustedIssuer(issuer)
    this.#client = client
    this.#fetch = fetch
    this.#now = now
  }

  // Returns {subject, application} for an active token. Returns null when Keycloak refuses the token.
  // Throws when Keycloak cannot answer or refuses this server, so a fault never looks like a valid sign-in.
  async check(accessToken) {
    if (!nonEmpty(accessToken) || accessToken.length > MAX_TOKEN || /[\s\u0000-\u001f\u007f]/.test(accessToken)) return null
    const client = await this.#client()
    if (!nonEmpty(client?.id) || !nonEmpty(client?.secret) || CONTROL.test(client.id) || CONTROL.test(client.secret)) {
      throw new Error('Rapor istemcisi eksik')
    }
    const basic = Buffer.from(encodeURIComponent(client.id) + ':' + encodeURIComponent(client.secret)).toString('base64')
    const response = await this.#fetch(this.#issuer + '/protocol/openid-connect/token/introspect', {
      method: 'POST', redirect: 'error', credentials: 'omit',
      headers: {authorization: 'Basic ' + basic, 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json'},
      body: new URLSearchParams({token: accessToken, token_type_hint: 'access_token'}).toString(),
    })
    if (!response?.ok) throw new Error('Keycloak isteği başarısız: ' + (response?.status ?? 'yanıt yok'))
    const info = await response.json()
    if (info?.active !== true) return null
    const audiences = Array.isArray(info.aud) ? info.aud : [info.aud]
    if (!audiences.includes(client.id)) return null
    // Check the answer again. A token of another realm, an ID token or an old token is not enough.
    if (info.iss !== this.#issuer || info.typ !== 'Bearer') return null
    if (!Number.isFinite(info.exp) || info.exp * 1000 <= this.#now()) return null
    if (!nonEmpty(info.sub) || !nonEmpty(info.azp) || !CLIENT_ID.test(info.azp)) return null
    return Object.freeze({subject: info.sub, application: info.azp})
  }
}

export class OrganizationSecurityReport {
  #keycloak
  #audit
  #organizationAt
  #tokens
  #applications
  #role
  #now
  #maxDays
  #dateKey
  #label

  constructor({keycloak, tokens, organizationAt, audit, applications, role = ORG_ADMIN_ROLE, now = Date.now, timeZone = 'Europe/Istanbul', maxDays = 31}) {
    for (const method of ['realmRoles', 'user', 'events']) {
      if (typeof keycloak?.[method] !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (typeof tokens?.check !== 'function') throw new TypeError('Eksik oturum denetimi')
    if (!Array.isArray(applications) || !applications.length ||
        !applications.every(id => typeof id === 'string' && CLIENT_ID.test(id))) {
      throw new TypeError('Geçersiz uygulama listesi')
    }
    if (typeof role !== 'string' || !role) throw new TypeError('Geçersiz yönetici rolü')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (!Number.isInteger(maxDays) || maxDays < 1 || maxDays > 366) throw new TypeError('Geçersiz dönem sınırı')
    if (typeof organizationAt !== 'function') throw new TypeError('Üyelik geçmişi eksik')
    if (audit !== undefined && (typeof audit?.providerChanges !== 'function' || !nonEmpty(keycloak.issuer))) {
      throw new TypeError('Eksik değişiklik kaydı deposu')
    }
    this.#audit = audit
    this.#organizationAt = organizationAt
    this.#keycloak = keycloak
    this.#tokens = tokens
    this.#applications = new Set(applications)
    this.#role = role
    this.#now = now
    this.#maxDays = maxDays
    // Example: "2026-12-23" for the day key and "23 Aralık 2026 Çarşamba" for the label.
    this.#dateKey = new Intl.DateTimeFormat('en-US', {year: 'numeric', month: '2-digit', day: '2-digit', timeZone})
    this.#label = new Intl.DateTimeFormat('tr-TR', {day: 'numeric', month: 'long', year: 'numeric', weekday: 'long', timeZone})
  }

  // Returns the admin's organization, or {status} when the sign-in is not enough.
  async #admin(accessToken) {
    const session = await this.#tokens.check(accessToken)
    if (!session) return {status: 401}
    // Only the listed applications may ask for the report.
    if (!this.#applications.has(session.application)) return {status: 403}
    const roles = await this.#keycloak.realmRoles(session.subject)
    if (!Array.isArray(roles) || !roles.includes(this.#role)) return {status: 403}
    const user = await this.#keycloak.user(session.subject)
    if (user?.id !== session.subject) return {status: 403}
    const organization = tenantOf(user)
    if (!organization) return {status: 403}
    // A login can change idp_tenant. Only a separate realm role grants the organization.
    if (!roles.includes(this.#role + ':' + organization)) return {status: 403}
    // A missing or unclear end of the admin right means no right.
    const until = untilOf(user)
    const now = this.#now()
    if (until === undefined || !Number.isFinite(now) || now >= until) return {status: 403}
    return {status: 200, organization}
  }

  // from and to are epoch milliseconds. Failures with from <= time < to are counted.
  // organization is optional. When it names another organization, nothing is read.
  async forToken(accessToken, {from, to, organization} = {}) {
    const admin = await this.#admin(accessToken)
    if (admin.status !== 200) return admin
    if (organization !== undefined && organization !== admin.organization) return {status: 403}
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to || to - from > this.#maxDays * DAY_MS) {
      return {status: 400}
    }

    const counts = new Map()
    const seen = new Set()
    let first = 0
    let complete = false
    // The server may return fewer events than asked. Read on until a page is empty.
    for (let page = 0; page < MAX_PAGES; page++) {
      const events = await this.#keycloak.events({types: ['LOGIN_ERROR'], first, max: PAGE_SIZE, dateFrom: from, dateTo: to})
      if (!Array.isArray(events) || events.length > PAGE_SIZE) throw new Error('Eksik rapor')
      if (events.length === 0) { complete = true; break }
      first += events.length
      for (const event of events) {
        // Check the server's answer again. A wrong filter must not add another type or time.
        if (event?.type !== 'LOGIN_ERROR' || !nonEmpty(event.id) || !EVENT_ID.test(event.id) || seen.has(event.id)) continue
        if (!Number.isFinite(event.time) || event.time < from || event.time >= to) continue
        seen.add(event.id)
        if (!nonEmpty(event.userId)) continue
        const owner = await this.#organizationAt({subject: event.userId, time: event.time, eventId: event.id})
        if (owner === null) continue
        if (!nonEmpty(owner) || !ORGANIZATION.test(owner)) throw new Error('Üyelik geçmişi eksik')
        if (owner !== admin.organization) continue
        const day = this.#day(event.time)
        counts.set(day, (counts.get(day) ?? 0) + 1)
      }
    }
    // A cut-off list would show a total that is too small. Show no total instead.
    if (!complete) throw new Error('Rapor tamamlanamadı')

    let audit
    if (this.#audit) {
      const issuer = this.#keycloak.issuer
      const records = await this.#audit.providerChanges({issuer, organization: admin.organization, from, to})
      audit = records.map(({time, actor, target, changes}) => {
        const ms = instantOf(time)
        if (target.organization !== admin.organization || actor.issuer !== issuer || target.kind !== 'identity-provider' ||
            !auditLabel(actor.subject) || !auditLabel(target.alias) ||
            !Array.isArray(changes) || changes.length === 0 || changes.some(change => !auditLabel(change?.setting)) ||
            !Number.isFinite(ms) || ms < from || ms >= to) throw new Error('Geçersiz değişiklik kaydı')
        return {time, actor: actor.subject, provider: target.alias, settings: changes.map(change => change.setting)}
      })
    }
    const days = [...counts.keys()].sort().map(date => Object.freeze({date, label: this.#labels.get(date), failures: counts.get(date)}))
    return {
      status: 200,
      organization: admin.organization,
      from: new Date(from).toISOString(),
      to: new Date(to).toISOString(),
      total: days.reduce((sum, day) => sum + day.failures, 0),
      days,
      ...(audit && {audit}),
    }
  }

  #labels = new Map()

  #day(time) {
    const date = new Date(time)
    const key = Object.fromEntries(this.#dateKey.formatToParts(date).map(part => [part.type, part.value]))
    const day = `${key.year}-${key.month}-${key.day}`
    if (!this.#labels.has(day)) {
      const parts = Object.fromEntries(this.#label.formatToParts(date).map(part => [part.type, part.value]))
      this.#labels.set(day, `${parts.day} ${parts.month} ${parts.year} ${parts.weekday}`)
    }
    return day
  }
}

const json = (status, body) => new Response(JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

const ERRORS = {
  400: 'Geçersiz rapor dönemi',
  401: 'Giriş gerekli',
  403: 'Bu raporu yalnız kendi kurumunun yöneticisi görür',
  404: 'Sayfa bulunamadı',
  405: 'Yöntem desteklenmiyor',
  502: 'Güvenlik özeti şu anda hazırlanamıyor',
}

// Web standard request handler.
// GET /organization/security-report?from=2026-12-22T21:00:00Z&to=2026-12-23T21:00:00Z
// The admin sends their own access token. The organization value in the address is optional.
export function securityReportHandler(report, {path = '/organization/security-report'} = {}) {
  if (typeof report?.forToken !== 'function') throw new TypeError('Eksik güvenlik özeti')
  return async request => {
    const url = new URL(request.url)
    if (url.pathname.replace(/\/+$/, '') !== path) return json(404, {error: ERRORS[404]})
    if (request.method !== 'GET') return json(405, {error: ERRORS[405]})
    const match = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')
    if (!match) return json(401, {error: ERRORS[401]})
    const organization = url.searchParams.get('organization') ?? undefined
    try {
      const answer = await report.forToken(match[1], {
        from: instantOf(url.searchParams.get('from') ?? ''),
        to: instantOf(url.searchParams.get('to') ?? ''),
        organization,
      })
      if (answer.status !== 200) return json(answer.status, {error: ERRORS[answer.status] ?? ERRORS[403]})
      return json(200, {organization: answer.organization, from: answer.from, to: answer.to, total: answer.total, days: answer.days, audit: answer.audit})
    } catch {
      // The error text may come from Keycloak. Only a fixed message is shown.
      return json(502, {error: ERRORS[502]})
    }
  }
}

// Wires the report to Keycloak 26 for production.
// serviceToken returns an admin API token of a service account with view-users and view-events.
// client returns {id, secret} of the confidential client that may call token introspection.
// applications lists the client ids whose tokens may ask for the report.
// organizationAt({subject, time, eventId}) uses trusted membership history. Return null
// for no membership and throw if history is unavailable. Never substitute the current tenant.
export function createSecurityReport({url, realm, serviceToken, client, organizationAt, audit, applications, fetch = globalThis.fetch, now = Date.now, timeZone, maxDays, path}) {
  // KeycloakAdmin normally treats a non-list as an empty page. Reports must fail closed.
  const strictFetch = async (input, options) => {
    const response = await fetch(input, options)
    if (response.ok && new URL(input).pathname.endsWith('/events')) {
      if (!Array.isArray(await response.clone().json())) throw new Error('Eksik rapor')
    }
    return response
  }
  const keycloak = new KeycloakAdmin({url, realm, token: serviceToken, fetch: strictFetch})
  const tokens = new KeycloakTokenIntrospection({issuer: keycloak.issuer, client, fetch, now})
  return securityReportHandler(new OrganizationSecurityReport({keycloak, tokens, organizationAt, audit, applications, now, timeZone, maxDays}), {path})
}
