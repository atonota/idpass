// Sign-in history for the account holder. Runs on a server next to Keycloak, never in the browser.
// Keycloak checks the person's access token and keeps the LOGIN events. This module only reads them.
// The answer holds a plain time and a short device name. It never carries an IP address,
// a session id, a code or a token.

const MAX_ENTRIES = 100

const BROWSERS = [
  [/\bEdg(?:e|A|iOS)?\//, 'Edge'],
  [/\b(?:OPR|Opera)\//, 'Opera'],
  [/\bSamsungBrowser\//, 'Samsung Internet'],
  [/\b(?:Firefox|FxiOS)\//, 'Firefox'],
  [/\b(?:Chrome|CriOS|Chromium)\//, 'Chrome'],
  [/\bVersion\/[\d.]+.*\bSafari\//, 'Safari'],
]

const SYSTEMS = [
  [/\biPhone\b/, 'iPhone'],
  [/\biPad\b/, 'iPad'],
  [/\bAndroid\b/, 'Android'],
  [/\bWindows\b/, 'Windows'],
  [/\bCrOS\b/, 'ChromeOS'],
  [/\bMac OS X\b|\bMacintosh\b/, 'Mac'],
  [/\bLinux\b/, 'Linux'],
]

// Turns a long user agent into "Chrome, Windows". Unknown parts are left out.
export function deviceName(agent) {
  if (typeof agent !== 'string' || !agent) return 'Bilinmeyen cihaz'
  agent = agent.slice(0, 512)
  const browser = BROWSERS.find(([pattern]) => pattern.test(agent))?.[1]
  const system = SYSTEMS.find(([pattern]) => pattern.test(agent))?.[1]
  return [browser, system].filter(Boolean).join(', ') || 'Bilinmeyen cihaz'
}

// Reads the history of one account. The account always comes from Keycloak, never from the request.
export class LoginHistory {
  #keycloak
  #format
  #limit

  constructor({keycloak, timeZone = 'Europe/Istanbul', limit = 20}) {
    if (typeof keycloak?.accountOf !== 'function' || typeof keycloak?.loginEvents !== 'function') {
      throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_ENTRIES) throw new TypeError('Geçersiz kayıt sınırı')
    this.#keycloak = keycloak
    this.#limit = limit
    // Example: "23 Aralık 2026 Çarşamba 14:05".
    this.#format = new Intl.DateTimeFormat('tr-TR', {
      day: 'numeric', month: 'long', year: 'numeric', weekday: 'long',
      hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone,
    })
  }

  // Returns null when Keycloak does not accept the token.
  async forToken(accessToken) {
    const account = await this.#keycloak.accountOf(accessToken)
    if (!account) return null
    const events = await this.#keycloak.loginEvents({user: account, max: this.#limit})
    // Check the owner again. A wrong filter on the server must not show another account's sign-ins.
    return events
      .filter(event => event?.type === 'LOGIN' && !event.error && event.userId === account && Number.isFinite(event.time))
      .sort((a, b) => b.time - a.time)
      .slice(0, this.#limit)
      .map(event => this.#entry(event))
  }

  #entry(event) {
    const time = new Date(event.time)
    const parts = Object.fromEntries(this.#format.formatToParts(time).map(part => [part.type, part.value]))
    return Object.freeze({
      time: time.toISOString(),
      when: `${parts.day} ${parts.month} ${parts.year} ${parts.weekday} ${parts.hour}:${parts.minute}`,
      device: deviceName(event.details?.user_agent),
    })
  }
}

const json = (status, body) => new Response(body === undefined ? null : JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

// Web standard request handler, for example GET /account/login-history.
// The browser sends the person's own access token. Query values are ignored.
export function loginHistoryHandler(history) {
  if (typeof history?.forToken !== 'function') throw new TypeError('Eksik giriş geçmişi')
  return async request => {
    if (request.method !== 'GET') return json(405, {error: 'Yöntem desteklenmiyor'})
    const header = request.headers.get('authorization') ?? ''
    const match = /^Bearer ([^\s]+)$/.exec(header)
    if (!match) return json(401, {error: 'Giriş gerekli'})
    try {
      const entries = await history.forToken(match[1])
      if (!entries) return json(401, {error: 'Giriş gerekli'})
      return json(200, {entries})
    } catch {
      return json(502, {error: 'Giriş geçmişi şu anda okunamıyor'})
    }
  }
}

// Organization sign-in history for an organization auditor. Runs on a server next to Keycloak.
// The organization is the idp_tenant attribute on the Keycloak user record. Keycloak copies it at each login.
// Each answer row holds only the organization, the time, the application and the result.
// It never carries a user name, an IP address, a session id, a code, a password or a token.
export const ORG_AUDITOR_ROLE = 'idpass-org-auditor'
const PAGE_SIZE = 100
const MAX_PAGES = 20
const RESULTS = {LOGIN: 'success', LOGIN_ERROR: 'failure'}
const APPLICATION = /^[\w.:\-]{1,255}$/

const tenantOf = user => {
  const value = user?.attributes?.idp_tenant
  const tenant = Array.isArray(value) ? value[0] : value
  return typeof tenant === 'string' && tenant ? tenant : null
}

export class OrganizationLoginHistory {
  #keycloak
  #format
  #limit
  #role

  constructor({keycloak, timeZone = 'Europe/Istanbul', limit = 50, role = ORG_AUDITOR_ROLE}) {
    for (const method of ['accountOf', 'signInEvents', 'realmRoles', 'user']) {
      if (typeof keycloak?.[method] !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_ENTRIES) throw new TypeError('Geçersiz kayıt sınırı')
    if (typeof role !== 'string' || !role) throw new TypeError('Geçersiz denetçi rolü')
    this.#keycloak = keycloak
    this.#limit = limit
    this.#role = role
    this.#format = new Intl.DateTimeFormat('tr-TR', {
      day: 'numeric', month: 'long', year: 'numeric', weekday: 'long',
      hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone,
    })
  }

  // Returns {status: 401} without a valid sign-in and {status: 403} for a non-auditor.
  // The auditor and the organization always come from Keycloak, never from the request.
  async forToken(accessToken) {
    const auditor = await this.#keycloak.accountOf(accessToken)
    if (!auditor) return {status: 401}
    const roles = await this.#keycloak.realmRoles(auditor)
    if (!roles.includes(this.#role)) return {status: 403}
    const organization = tenantOf(await this.#keycloak.user(auditor))
    if (!organization) return {status: 403}

    const members = new Map()
    const belongs = async userId => {
      if (typeof userId !== 'string' || !userId) return false
      if (!members.has(userId)) {
        members.set(userId, this.#keycloak.user(userId).then(user => tenantOf(user) === organization, () => false))
      }
      return members.get(userId)
    }

    const entries = []
    // The server may return fewer events than asked. Read on from where the last page ended until a page is empty.
    let first = 0
    for (let page = 0; page < MAX_PAGES && entries.length < this.#limit; page++) {
      const events = await this.#keycloak.signInEvents({first, max: PAGE_SIZE})
      if (!Array.isArray(events) || events.length === 0) break
      first += events.length
      for (const event of events) {
        if (entries.length >= this.#limit) break
        if (!RESULTS[event?.type] || !Number.isFinite(event.time)) continue
        if (!await belongs(event.userId)) continue
        entries.push(this.#entry(organization, event))
      }
    }
    entries.sort((a, b) => b.time.localeCompare(a.time))
    return {status: 200, organization, entries}
  }

  #entry(organization, event) {
    const time = new Date(event.time)
    const parts = Object.fromEntries(this.#format.formatToParts(time).map(part => [part.type, part.value]))
    return Object.freeze({
      organization,
      time: time.toISOString(),
      when: `${parts.day} ${parts.month} ${parts.year} ${parts.weekday} ${parts.hour}:${parts.minute}`,
      application: typeof event.clientId === 'string' && APPLICATION.test(event.clientId) ? event.clientId : 'Bilinmeyen uygulama',
      result: RESULTS[event.type],
    })
  }
}

// Web standard request handler, for example GET /organization/login-history.
// The auditor sends their own access token. Query values are ignored.
export function organizationHistoryHandler(history) {
  if (typeof history?.forToken !== 'function') throw new TypeError('Eksik kurum giriş geçmişi')
  return async request => {
    if (request.method !== 'GET') return json(405, {error: 'Yöntem desteklenmiyor'})
    const match = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')
    if (!match) return json(401, {error: 'Giriş gerekli'})
    try {
      const answer = await history.forToken(match[1])
      if (answer.status === 401) return json(401, {error: 'Giriş gerekli'})
      if (answer.status === 403) return json(403, {error: 'Bu kayıtları yalnız kurum denetçisi görür'})
      return json(200, {organization: answer.organization, entries: answer.entries})
    } catch {
      return json(502, {error: 'Kurum giriş geçmişi şu anda okunamıyor'})
    }
  }
}
