// Security notices that idpass sends after Keycloak finishes an account change.
// Keycloak stays the owner of the account. This module only reads its events and never changes the user.

const TEXT = Object.freeze({
  tr: Object.freeze({
    subject: 'Hesabınızın e-posta adresi değişti',
    body: [
      'Merhaba,',
      '',
      'Hesabınızın e-posta adresi değiştirildi.',
      'Bu adres artık hesabınızda kayıtlı değil.',
      '',
      'Bu değişikliği siz yaptıysanız bir şey yapmanıza gerek yok.',
      'Bu değişikliği siz yapmadıysanız hemen destek ekibimize yazın.',
      '',
      'Bu e-postada bağlantı yoktur. Sizden parola veya kod istemiyoruz.',
    ].join('\n'),
  }),
  en: Object.freeze({
    subject: 'The email address of your account changed',
    body: [
      'Hello,',
      '',
      'The email address of your account was changed.',
      'This address is no longer saved in your account.',
      '',
      'If you made this change, you do not need to do anything.',
      'If you did not make this change, contact our support team now.',
      '',
      'This email has no links. We never ask for your password or a code.',
    ].join('\n'),
  }),
})

// The text never depends on the event, so it cannot carry the new address, a link or a code.
export function emailChangedNotice(locale = 'tr') {
  const lang = typeof locale === 'string' && /^en(-|$)/i.test(locale) ? 'en' : 'tr'
  return TEXT[lang]
}

const ADDRESS = /^[^\s@<>]+@[^\s@<>]+$/

// Listens to Keycloak user events. Only a finished UPDATE_EMAIL event sends a notice.
// Keycloak 26 records that event when the link in the new mailbox is opened.
// A pending request only records SEND_VERIFY_EMAIL, so it never reaches the old mailbox.
export class EmailChangeNotifier {
  #send
  #locale
  #seen = new Set()
  #limit

  // One notifier serves one realm. Feed it only that realm's events.
  constructor({send, locale = 'tr', remember = 1000}) {
    if (typeof send !== 'function') throw new TypeError('Geçersiz posta gönderici')
    this.#send = send
    this.#locale = locale
    this.#limit = remember
  }

  // Returns true when a notice went out. Every other event is ignored without a log line.
  async handle(event) {
    if (!event || typeof event !== 'object') return false
    if (event.type !== 'UPDATE_EMAIL' || event.error) return false
    const details = event.details ?? {}
    const previous = typeof details.previous_email === 'string' ? details.previous_email.trim() : ''
    const updated = typeof details.updated_email === 'string' ? details.updated_email.trim() : ''
    if (!ADDRESS.test(previous) || !updated || previous.toLowerCase() === updated.toLowerCase()) return false
    const key = typeof event.id === 'string' && event.id ? event.id
      : [event.userId, event.time, previous.toLowerCase()].join('|')
    if (this.#seen.has(key)) return false
    this.#seen.add(key)
    if (this.#seen.size > this.#limit) this.#seen.delete(this.#seen.values().next().value)
    const {subject, body} = emailChangedNotice(this.#locale)
    try {
      await this.#send({to: previous, subject, text: body})
    } catch (error) {
      this.#seen.delete(key)
      throw new Error('Güvenlik bildirimi gönderilemedi', {cause: error})
    }
    return true
  }

  // Reads the available events from a source and handles them in time order.
  async drain(source) {
    let sent = 0
    const events = await source.next()
    for (const event of [...events].sort((a, b) => (a.time ?? 0) - (b.time ?? 0))) {
      if (await this.handle(event)) sent++
      source.acknowledge?.(event.time)
    }
    return sent
  }
}

// Reads finished email changes from the Keycloak admin REST API.
// The caller supplies an admin token for a service account with the view-events role.
// Enable events for the realm in keycloak.json so Keycloak stores UPDATE_EMAIL.
export class KeycloakEventSource {
  #url
  #realm
  #token
  #fetch
  #since

  constructor({url, realm, token, fetch: fetcher = globalThis.fetch, since = Date.now()}) {
    const base = new URL(url)
    if (base.username || base.password || base.hash || base.search ||
        !(base.protocol === 'https:' || (base.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(base.hostname)))) {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    if (typeof realm !== 'string' || !realm) throw new TypeError('Geçersiz kimlik alanı')
    if (typeof token !== 'function') throw new TypeError('Geçersiz erişim anahtarı sağlayıcı')
    if (typeof fetcher !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#url = base.href.replace(/\/+$/, '')
    this.#realm = realm
    this.#token = token
    this.#fetch = fetcher
    this.#since = since
  }

  async next() {
    const address = new URL(this.#url + '/admin/realms/' + encodeURIComponent(this.#realm) + '/events')
    address.searchParams.set('type', 'UPDATE_EMAIL')
    address.searchParams.set('dateFrom', new Date(this.#since).toISOString().slice(0, 10))
    address.searchParams.set('max', '100')
    const fresh = []
    for (let first = 0; ; first += 100) {
      address.searchParams.set('first', String(first))
      const response = await this.#fetch(address.href, {redirect: 'error', headers: {authorization: 'Bearer ' + await this.#token()}})
      if (!response.ok) throw new Error('Kimlik olayları okunamadı')
      const events = await response.json()
      if (!Array.isArray(events)) throw new Error('Kimlik olayları okunamadı')
      fresh.push(...events.filter(event => Number.isFinite(event?.time) && event.time >= this.#since))
      if (events.length < 100) return fresh
    }
  }

  acknowledge(time) {
    if (Number.isFinite(time)) this.#since = Math.max(this.#since, time)
  }
}
