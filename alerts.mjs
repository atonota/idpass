// New-device sign-in alerts. Runs on a server next to Keycloak, never in the browser.
// Keycloak records LOGIN events. This module reads them, keeps only hashed device keys
// and mails a short warning to the account's verified address. It stores no passwords,
// codes, session ids or tokens.
import {createHash} from 'node:crypto'
import {connect as connectTcp} from 'node:net'
import {connect as connectTls} from 'node:tls'

const control = /[\u0000-\u001f\u007f]/
const clean = (value, limit) => typeof value === 'string'
  ? value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, limit)
  : ''

export function verifiedAddress(user) {
  if (!user || user.emailVerified !== true || typeof user.email !== 'string') return null
  const email = user.email.trim()
  if (email.length > 254 || control.test(email) || !/^[^\s<>@",;]+@[^\s<>@",;]+\.[^\s<>@",;]+$/.test(email)) return null
  return email
}

// Keeps state in memory. Give a persistent implementation with the same methods in production.
export class MemoryDeviceRegistry {
  #devices = new Map()
  #events = new Set()

  async hasDevices(account) { return (this.#devices.get(account)?.size ?? 0) > 0 }
  async knows(account, device) { return this.#devices.get(account)?.has(device) === true }
  async remember(account, device) {
    if (!this.#devices.has(account)) this.#devices.set(account, new Set())
    this.#devices.get(account).add(device)
  }
  async seen(event) { return this.#events.has(event) }
  async markSeen(event) { this.#events.add(event) }
}

// Reads events and users through the Keycloak admin REST API with a service account token.
export class KeycloakAdmin {
  #base
  #realm
  #token
  #fetch

  constructor({url, realm, token, fetch = globalThis.fetch}) {
    const base = new URL(url)
    if (base.username || base.password || base.search || base.hash ||
        !(base.protocol === 'https:' || (base.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(base.hostname)))) {
      throw new TypeError('Geçersiz Keycloak adresi')
    }
    if (typeof realm !== 'string' || !realm) throw new TypeError('Geçersiz kimlik alanı')
    if (typeof token !== 'function' || typeof fetch !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
    this.#base = base.href.replace(/\/+$/, '')
    this.#realm = realm
    this.#token = token
    this.#fetch = fetch
  }

  get issuer() { return this.#base + '/realms/' + encodeURIComponent(this.#realm) }

  async #get(path, query = {}) {
    const url = new URL(this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + path)
    for (const [key, value] of Object.entries(query)) {
      for (const item of [value].flat()) url.searchParams.append(key, String(item))
    }
    const response = await this.#fetch(url, {redirect: 'error', headers: {authorization: 'Bearer ' + await this.#token(), accept: 'application/json'}})
    if (!response.ok) throw new Error('Keycloak isteği başarısız: ' + response.status)
    return response.json()
  }

  // With user set, Keycloak returns only that account's sign-ins.
  async loginEvents({first = 0, max = 100, user} = {}) {
    const query = {type: user === undefined ? ['LOGIN', 'REFRESH_TOKEN'] : 'LOGIN', first, max}
    if (user !== undefined) {
      if (typeof user !== 'string' || !user) throw new TypeError('Geçersiz kullanıcı numarası')
      query.user = user
    }
    const events = await this.#get('/events', query)
    return Array.isArray(events) ? events : []
  }

  // Keycloak checks the person's own access token and names the account. Returns null when it refuses.
  async accountOf(accessToken) {
    if (typeof accessToken !== 'string' || !accessToken || control.test(accessToken)) return null
    const response = await this.#fetch(this.issuer + '/protocol/openid-connect/userinfo', {
      redirect: 'error', headers: {authorization: 'Bearer ' + accessToken, accept: 'application/json'},
    })
    if (response.status === 401 || response.status === 403) return null
    if (!response.ok) throw new Error('Keycloak isteği başarısız: ' + response.status)
    const info = await response.json()
    return typeof info?.sub === 'string' && info.sub ? info.sub : null
  }

  // Sign-in methods (RFC 8176 amr) of a session Keycloak still accepts. Returns null when it refuses.
  // Keycloak checks the token at userinfo first. Only then the amr claim of the same token is read.
  async signInMethods(accessToken, subject) {
    const account = await this.accountOf(accessToken)
    if (account === null || (subject !== undefined && account !== subject)) return null
    const parts = accessToken.split('.')
    if (parts.length !== 3) return null
    let claims
    try {
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    } catch {
      return null
    }
    if (!claims || typeof claims !== 'object' || claims.sub !== account || claims.iss !== this.issuer) return null
    if (!Array.isArray(claims.amr)) return []
    return Object.freeze(claims.amr.filter(item => typeof item === 'string'))
  }

  // Successful and failed sign-ins of the whole realm, newest first. Keycloak cannot filter by organization.
  async signInEvents({first = 0, max = 100} = {}) {
    if (!Number.isInteger(first) || first < 0 || !Number.isInteger(max) || max < 1) throw new TypeError('Geçersiz sayfa')
    const events = await this.#get('/events', {type: ['LOGIN', 'LOGIN_ERROR'], first, max})
    return Array.isArray(events) ? events : []
  }

  // Events of the given types in a time range, newest first. dateFrom and dateTo are epoch milliseconds.
  async events({types, first = 0, max = 100, dateFrom, dateTo} = {}) {
    if (!Array.isArray(types) || !types.length || !types.every(type => typeof type === 'string' && /^[A-Z_]{1,64}$/.test(type))) {
      throw new TypeError('Geçersiz olay türü')
    }
    if (!Number.isInteger(first) || first < 0 || !Number.isInteger(max) || max < 1) throw new TypeError('Geçersiz sayfa')
    const query = {type: types, first, max}
    for (const [key, value] of [['dateFrom', dateFrom], ['dateTo', dateTo]]) {
      if (value === undefined) continue
      if (!Number.isFinite(value)) throw new TypeError('Geçersiz tarih')
      query[key] = new Date(value).toISOString().slice(0, 10)
    }
    const events = await this.#get('/events', query)
    return Array.isArray(events) ? events : []
  }

  // Realm role names of one account, including roles from groups and composite roles.
  async realmRoles(id) {
    if (typeof id !== 'string' || !id) throw new TypeError('Geçersiz kullanıcı numarası')
    const roles = await this.#get('/users/' + encodeURIComponent(id) + '/role-mappings/realm/composite')
    return Array.isArray(roles) ? roles.map(role => role?.name).filter(name => typeof name === 'string') : []
  }

  async user(id) { return this.#get('/users/' + encodeURIComponent(id)) }

  // Current realm settings. Needs view-realm.
  async realm() { return this.#get('') }

  // Writes updated realm settings back. Needs manage-realm.
  async updateRealm(representation) {
    if (!representation || typeof representation !== 'object' || Array.isArray(representation) ||
        representation.realm !== this.#realm) {
      throw new TypeError('Kimlik alanı adı değişemez')
    }
    const url = this.#base + '/admin/realms/' + encodeURIComponent(this.#realm)
    const response = await this.#fetch(url, {
      method: 'PUT', redirect: 'error',
      headers: {authorization: 'Bearer ' + await this.#token(), 'content-type': 'application/json'},
      body: JSON.stringify(representation),
    })
    if (!response.ok) throw new Error('Keycloak isteği başarısız: ' + response.status)
  }

  // Realm admin events without raw representations when adminEventsDetailsEnabled stays false.
  async adminEvents({first = 0, max = 100} = {}) {
    if (!Number.isInteger(first) || first < 0 || !Number.isInteger(max) || max < 1) throw new TypeError('Geçersiz sayfa')
    const events = await this.#get('/admin-events', {first, max})
    return Array.isArray(events) ? events : []
  }

  // One identity provider of the realm. Needs view-identity-providers.
  async identityProviderMappers(alias) {
    if (typeof alias !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/i.test(alias)) throw new TypeError('Geçersiz sağlayıcı adı')
    return this.#get('/identity-providers/instances/' + encodeURIComponent(alias) + '/mappers')
  }

  async identityProvider(alias) {
    if (typeof alias !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/i.test(alias)) throw new TypeError('Geçersiz sağlayıcı adı')
    return this.#get('/identity-providers/instances/' + encodeURIComponent(alias))
  }

  // Writes the whole provider back. Needs manage-identity-providers.
  async updateIdentityProvider(alias, representation) {
    if (typeof alias !== 'string' || !/^[a-z0-9][a-z0-9_-]*$/i.test(alias)) throw new TypeError('Geçersiz sağlayıcı adı')
    if (representation?.alias !== alias) throw new TypeError('Sağlayıcı adı değişemez')
    const url = this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + '/identity-providers/instances/' + encodeURIComponent(alias)
    const response = await this.#fetch(url, {
      method: 'PUT', redirect: 'error',
      headers: {authorization: 'Bearer ' + await this.#token(), 'content-type': 'application/json'},
      body: JSON.stringify(representation),
    })
    if (!response.ok) throw new Error('Keycloak isteği başarısız: ' + response.status)
  }
}

// Minimal SMTP sender. Use secure: true for implicit TLS outside the local trial.
export class SmtpMailer {
  #options

  constructor({host, port = 25, from, secure = false, timeout = 10000}) {
    if (typeof host !== 'string' || !host || !Number.isInteger(Number(port))) throw new TypeError('Geçersiz posta sunucusu')
    if (!secure && !['localhost', '127.0.0.1', '::1'].includes(host)) throw new TypeError('TLS gerekli')
    from = verifiedAddress({email: from, emailVerified: true})
    if (!from) throw new TypeError('Geçersiz gönderen adresi')
    this.#options = {host, port: Number(port), from, secure, timeout}
  }

  async send({to, subject, text}) {
    return this.#deliver(to, from => message({from, to, subject, text}))
  }

  // Forwards a message that another sender already wrote, for example Keycloak.
  // The envelope sender stays this mailer's address. Lines that start with a dot are escaped.
  async relay({to, data}) {
    if (typeof data !== 'string' || !data) throw new Error('Boş ileti')
    return this.#deliver(to, () => data.replace(/\r?\n/g, '\r\n').replace(/\r\n$/, '').replace(/^\./gm, '..'))
  }

  async #deliver(to, body) {
    to = verifiedAddress({email: to, emailVerified: true})
    if (!to) throw new Error('Geçersiz alıcı adresi')
    const {host, port, from, secure, timeout} = this.#options
    const socket = secure ? connectTls({host, port, servername: host}) : connectTcp({host, port})
    socket.setEncoding('utf8')
    socket.setTimeout(timeout, () => socket.destroy(new Error('Posta sunucusu yanıt vermedi')))
    const next = replies(socket)
    const step = async (line, ...codes) => {
      if (line !== undefined) socket.write(line + '\r\n')
      const code = await next()
      if (!codes.includes(code)) throw new Error('Posta sunucusu reddetti: ' + code)
    }
    try {
      await step(undefined, 220)
      await step('EHLO idpass', 250)
      await step(`MAIL FROM:<${from}>`, 250)
      await step(`RCPT TO:<${to}>`, 250, 251)
      await step('DATA', 354)
      await step(body(from) + '\r\n.', 250)
      socket.write('QUIT\r\n')
    } finally {
      socket.end()
    }
  }
}

function replies(socket) {
  const codes = [], waiting = []
  let buffer = '', failure
  const settle = () => {
    while (waiting.length && (codes.length || failure)) {
      const {resolve, reject} = waiting.shift()
      if (codes.length) resolve(codes.shift())
      else reject(failure)
    }
  }
  socket.on('data', chunk => {
    buffer += chunk
    let index
    while ((index = buffer.indexOf('\r\n')) >= 0) {
      const line = buffer.slice(0, index)
      buffer = buffer.slice(index + 2)
      if (/^\d{3}(?: |$)/.test(line)) codes.push(Number(line.slice(0, 3)))
    }
    settle()
  })
  const fail = error => { failure ??= error ?? new Error('Posta bağlantısı kapandı'); settle() }
  socket.on('error', fail)
  socket.on('close', () => fail())
  return () => new Promise((resolve, reject) => { waiting.push({resolve, reject}); settle() })
}

const base64Lines = value => Buffer.from(value, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').trimEnd()

function message({from, to, subject, text}) {
  return [
    `From: idpass <${from}>`,
    `To: <${to}>`,
    `Subject: =?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=`,
    `Date: ${new Date().toUTCString()}`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    base64Lines(text),
  ].join('\r\n')
}

const when = new Intl.DateTimeFormat('tr-TR', {dateStyle: 'full', timeStyle: 'short', timeZone: 'UTC'})

// Decides per Keycloak event. A sign-in from a new device is high risk and alerts the owner once.
// A first device, a known device and a token refresh are low risk and stay silent.
export class NewDeviceAlerts {
  #keycloak
  #mailer
  #registry
  #running = new Map()
  #queue = Promise.resolve()

  constructor({keycloak, mailer, registry = new MemoryDeviceRegistry()}) {
    if (typeof keycloak?.user !== 'function' || typeof keycloak?.issuer !== 'string' || typeof mailer?.send !== 'function') {
      throw new TypeError('Eksik uyarı bağlantısı')
    }
    this.#keycloak = keycloak
    this.#mailer = mailer
    this.#registry = registry
  }

  // Keycloak lists the newest event first. Handle the oldest first so the first device is learned first.
  async poll(options) {
    const events = await this.#keycloak.loginEvents(options)
    const results = []
    for (const event of [...events].reverse()) results.push(await this.handle(event))
    return results
  }

  handle(event) {
    const id = typeof event?.id === 'string' && event.id ? event.id : null
    if (!id || !['LOGIN', 'REFRESH_TOKEN'].includes(event.type) || typeof event.userId !== 'string' || !event.userId) {
      return Promise.resolve({result: 'ignored'})
    }
    if (this.#running.has(id)) return this.#running.get(id).then(() => ({id, result: 'duplicate'}))
    // One event at a time, so two logins from the same new device cannot both send a warning.
    const work = this.#queue.then(() => this.#process(id, event)).finally(() => this.#running.delete(id))
    this.#queue = work.catch(() => {})
    this.#running.set(id, work)
    return work
  }

  async #process(id, event) {
    if (await this.#registry.seen(id)) return {id, result: 'duplicate'}
    // A refresh keeps an existing session alive. It is routine and never teaches a device.
    if (event.type === 'REFRESH_TOKEN') {
      await this.#registry.markSeen(id)
      return {id, result: 'routine', risk: 'low'}
    }
    const ip = clean(event.ipAddress, 64)
    const agent = clean(event.details?.user_agent, 200)
    const account = this.#keycloak.issuer + '\n' + event.userId
    if (!ip && !agent) {
      await this.#registry.markSeen(id)
      return {id, result: 'undefined-device', risk: 'unknown'}
    }
    const device = createHash('sha256').update(agent + '\n' + ip).digest('hex')
    const finish = async (result, risk = 'low') => {
      await this.#registry.remember(account, device)
      await this.#registry.markSeen(id)
      return {id, result, risk}
    }
    if (!await this.#registry.hasDevices(account)) return finish('first-device')
    if (await this.#registry.knows(account, device)) return finish('known')
    const to = verifiedAddress(await this.#keycloak.user(event.userId))
    if (!to) return finish('unverified', 'high')
    try {
      await this.#mailer.send({to, subject: 'Hesabınıza yeni bir cihazdan giriş yapıldı', text: warning(event, agent, ip)})
    } catch {
      throw new Error('Uyarı gönderilemedi')
    }
    return finish('alerted', 'high')
  }
}

function warning(event, agent, ip) {
  const time = Number.isFinite(event.time) ? when.format(new Date(event.time)) + ' (UTC)' : 'bilinmiyor'
  return [
    'Hesabınıza yeni bir cihazdan giriş yapıldı.',
    '',
    'Giriş zamanı: ' + time,
    'Tarayıcı: ' + (agent || 'bilinmiyor'),
    'IP adresi: ' + (shortIp(ip) || 'bilinmiyor'),
    '',
    'Bu girişi inceleyin.',
    'Bu girişi siz yaptıysanız bir şey yapmanız gerekmez.',
    'Girişi siz yapmadıysanız parolanızı hemen değiştirin.',
    'Bu iletide bağlantı yoktur. Parolanızı her zamanki giriş sayfasından değiştirin.',
  ].join('\n')
}

// Safe view: the mail shows only the network part of the address, never the full address.
function shortIp(ip) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.replace(/\.\d{1,3}$/, '.x')
  if (ip.includes(':')) return ip.split(':').slice(0, 3).join(':') + ':…'
  return ''
}
