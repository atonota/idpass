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
