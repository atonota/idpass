// The security center shows the account owner's devices with the alerts that belong to each device.
// The owner comes only from a verified Keycloak access token. A subject named by the caller must be the same one.
// An alert is matched to a device through the Keycloak session it was raised for.
// No session id, token or key leaves this module. Data of any other account is left out.
// When the alert service is down the devices are still shown, but "no alerts" is never claimed.
import {createHash} from 'node:crypto'

const SEGMENT = /^[A-Za-z0-9._~-]+$/
const TEXT = /^[^\u0000-\u001f\u007f]{1,255}$/
const TYPE = /^[A-Z_]{1,64}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')

export const UNRECOGNIZED_DEVICE = 'Tanınmayan cihaz'
export const ALERTS_UNAVAILABLE = 'Uyarılara şu an erişilemiyor'

function segment(value) {
  return typeof value === 'string' && SEGMENT.test(value) && value !== '.' && value !== '..'
}

function text(value) {
  return typeof value === 'string' && TEXT.test(value) && value.trim() !== ''
}

function deviceIdText(value) {
  return text(value) && value === value.trim() && value !== '.' && value !== '..'
}

function sessionIdText(value) {
  return deviceIdText(value) && !/[/?#\\]/.test(value)
}

function millis(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= MAX_MS
}

function badDevices() {
  return new Error('Geçersiz cihaz verisi')
}

function badAlerts() {
  return new Error('Geçersiz uyarı verisi')
}

function httpsBase(baseUrl) {
  if (typeof baseUrl !== 'string') throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  const url = new URL(baseUrl)
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
  }
  return url.origin + url.pathname.replace(/\/+$/, '')
}

// Reads the Keycloak 26 Account API device list. lastAccess is in seconds there.
function readDevices(answer) {
  if (!Array.isArray(answer)) throw badDevices()
  const devices = []
  const seen = new Set()
  for (const device of answer) {
    if (!device || typeof device !== 'object') throw badDevices()
    const id = device.id ?? 'device-' + (devices.length + 1)
    if (!text(id) || seen.has(id)) throw badDevices()
    seen.add(id)
    if (!Array.isArray(device.sessions)) throw badDevices()
    for (const part of ['browser', 'os']) {
      if (device[part] !== undefined && device[part] !== null && device[part] !== '' && !text(device[part])) throw badDevices()
    }
    if (device.mobile !== undefined && typeof device.mobile !== 'boolean') throw badDevices()
    if (device.current != null && typeof device.current !== 'boolean') throw badDevices()
    if (device.lastAccess !== undefined && !millis(device.lastAccess * 1000)) throw badDevices()
    const sessions = []
    for (const session of device.sessions) {
      if (!session || typeof session !== 'object' || !text(session.id)) throw badDevices()
      sessions.push(session.id)
    }
    const browser = device.browser || device.sessions.find(session => text(session.browser))?.browser
    const label = [browser, device.os].filter(text).join(', ')
    devices.push({
      id,
      // A position can group alerts for this response, never select a device for deletion.
      stableId: device.id != null,
      label: label || UNRECOGNIZED_DEVICE,
      recognized: label !== '',
      current: device.current === true || device.sessions.some(session => session.current === true),
      mobile: device.mobile === true,
      lastAccess: device.lastAccess === undefined ? undefined : device.lastAccess * 1000,
      sessions,
    })
  }
  return devices
}

// Keeps only the verified owner's alerts. A broken record makes the whole alert answer unusable.
function readAlerts(answer, subject) {
  if (!Array.isArray(answer)) throw badAlerts()
  const alerts = []
  for (const alert of answer) {
    if (!alert || typeof alert !== 'object' || !segment(alert.userId)) throw badAlerts()
    if (alert.userId !== subject) continue
    if (!text(alert.id) || !text(alert.sessionId) || typeof alert.type !== 'string' || !TYPE.test(alert.type) ||
        !millis(alert.time)) {
      throw badAlerts()
    }
    alerts.push({id: alert.id, sessionId: alert.sessionId, type: alert.type, time: alert.time})
  }
  return alerts
}

const visibleAlert = alert => Object.freeze({id: alert.id, type: alert.type, at: new Date(alert.time).toISOString()})

// devices.devices({issuer, subject, token, signal}) resolves to the Keycloak Account API device list.
// alerts.alerts({issuer, subject, signal}) resolves to [{id, userId, sessionId, type, time}]. time is in milliseconds.
// Both are trusted server connections. Tests may give stand-ins with the same methods.
export class SecurityCenter {
  #verify
  #devices
  #alerts
  #issuer
  #audience

  constructor({verifyAccessToken, devices, alerts, audience} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (!devices || typeof devices.devices !== 'function' || typeof devices.issuer !== 'string' || devices.issuer === '') {
      throw new TypeError('Geçersiz cihaz bağlantısı')
    }
    if (!alerts || typeof alerts.alerts !== 'function' || alerts.issuer !== devices.issuer) {
      throw new TypeError('Geçersiz uyarı bağlantısı')
    }
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    this.#verify = verifyAccessToken
    this.#devices = devices
    this.#alerts = alerts
    this.#issuer = devices.issuer
    this.#audience = audience
  }

  async #caller(input) {
    if (!input || typeof input !== 'object' || typeof input.token !== 'string' || input.token === '') {
      throw new TypeError('Geçersiz oturum')
    }
    let claims
    try {
      claims = await this.#verify(input.token)
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error('Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (claims.azp !== this.#audience || !audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    if (!segment(claims.sub)) throw new Error('Oturum doğrulanamadı')
    if (input.subject !== undefined && input.subject !== claims.sub) throw new Error('Başka hesap için işlem yapılamaz')
    return claims.sub
  }

  // input is {token, subject?, signal?}. Resolves to:
  //   {issuer, subject, alertsAvailable, alertsError?, devices: [{id, label, recognized, current, mobile, lastActivity, alerts}]}
  // alerts is an array when the alert service answered and null when it did not.
  // A device row with id null holds alerts whose session is no longer on any listed device.
  async load(input) {
    if (input && typeof input === 'object') input = {token: input.token, subject: input.subject, signal: input.signal}
    const subject = await this.#caller(input)
    return this.#view(subject, input)
  }

  // Ends the Keycloak sessions of one other device of the verified owner and returns the updated view.
  // The current device is closed with sign-out instead, and session ids still never leave this module.
  async closeDevice(input) {
    if (input && typeof input === 'object') {
      input = {token: input.token, deviceId: input.deviceId, subject: input.subject, signal: input.signal}
    }
    const subject = await this.#caller(input)
    if (!deviceIdText(input.deviceId)) throw new TypeError('Geçersiz cihaz')
    if (typeof this.#devices.endSession !== 'function') throw new TypeError('Geçersiz cihaz bağlantısı')
    const issuer = this.#issuer
    const request = Object.freeze({issuer, subject, token: input.token, signal: input.signal})
    let rawDevices
    try {
      rawDevices = await this.#devices.devices(request)
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    const devices = readDevices(rawDevices)
    const target = devices.find(device => device.id === input.deviceId)
    if (!target?.stableId || target.sessions.length === 0) {
      throw Object.assign(new Error('Cihaz bulunamadı'), {code: 'DEVICE_NOT_FOUND'})
    }
    if (target.current) {
      throw Object.assign(new Error('Kullandığınız cihaz için çıkış yapın'), {code: 'CURRENT_DEVICE'})
    }
    for (const sessionId of target.sessions) {
      if (!sessionIdText(sessionId)) throw badDevices()
      try {
        await this.#devices.endSession(Object.freeze({issuer, subject, token: input.token, sessionId, signal: input.signal}))
      } catch {
        throw new Error('Kimlik sağlayıcı yanıt vermedi')
      }
    }
    return this.#view(subject, input)
  }

  async #view(subject, input) {
    const issuer = this.#issuer
    const request = Object.freeze({issuer, subject, token: input.token, signal: input.signal})

    const [deviceAnswer, alertAnswer] = await Promise.allSettled([
      this.#devices.devices(request),
      this.#alerts.alerts(Object.freeze({issuer, subject, signal: input.signal})),
    ])
    if (deviceAnswer.status !== 'fulfilled') throw new Error('Kimlik sağlayıcı yanıt vermedi')
    const devices = readDevices(deviceAnswer.value)

    let alerts = null
    if (alertAnswer.status === 'fulfilled') {
      try { alerts = readAlerts(alertAnswer.value, subject) } catch { alerts = null }
    }

    const bySession = new Map()
    for (const device of devices) for (const session of device.sessions) bySession.set(session, device.id)
    const grouped = new Map(devices.map(device => [device.id, []]))
    const orphans = []
    for (const alert of alerts ?? []) {
      const owner = bySession.get(alert.sessionId)
      if (owner === undefined) orphans.push(alert)
      else grouped.get(owner).push(alert)
    }
    const newest = list => list.sort((a, b) => b.time - a.time).map(visibleAlert)

    const rows = devices
      .sort((a, b) => (b.lastAccess ?? -1) - (a.lastAccess ?? -1) || (a.id < b.id ? -1 : 1))
      .map(device => Object.freeze({
        id: device.id,
        ...(device.stableId ? {} : {canClose: false}),
        label: device.label,
        recognized: device.recognized,
        current: device.current,
        mobile: device.mobile,
        lastActivity: device.lastAccess === undefined ? null : new Date(device.lastAccess).toISOString(),
        alerts: alerts === null ? null : Object.freeze(newest(grouped.get(device.id))),
      }))
    if (orphans.length > 0) {
      rows.push(Object.freeze({
        id: null, label: UNRECOGNIZED_DEVICE, recognized: false, current: false, mobile: false, lastActivity: null,
        alerts: Object.freeze(newest(orphans)),
      }))
    }

    const view = {issuer, subject, alertsAvailable: alerts !== null, devices: Object.freeze(rows)}
    if (alerts === null) view.alertsError = ALERTS_UNAVAILABLE
    return Object.freeze(view)
  }
}

// Production device source. Keycloak 26 Account REST API with the owner's own token:
//   GET /realms/{realm}/account/sessions/devices
// Keycloak answers only for the account that owns the token. The token is never stored.
export class KeycloakAccountDevices {
  #base
  #realm
  #fetch

  constructor({baseUrl, realm, fetch = globalThis.fetch} = {}) {
    this.#base = httpsBase(baseUrl)
    if (!segment(realm)) throw new TypeError('Geçersiz alan adı')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#realm = realm
    this.#fetch = fetch
  }

  get issuer() { return this.#base + '/realms/' + encodeURIComponent(this.#realm) }

  async devices({token, signal} = {}) {
    if (typeof token !== 'string' || token === '') throw new Error('Giriş gerekli')
    const response = await this.#fetch(this.issuer + '/account/sessions/devices', {
      method: 'GET', redirect: 'error', cache: 'no-store', credentials: 'omit', signal,
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
    })
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
    return response.json()
  }

  async endSession({token, sessionId, signal} = {}) {
    if (typeof token !== 'string' || token === '') throw new Error('Giriş gerekli')
    if (!sessionIdText(sessionId)) throw new TypeError('Geçersiz oturum')
    const response = await this.#fetch(this.issuer + '/account/sessions/' + encodeURIComponent(sessionId), {
      method: 'DELETE', redirect: 'error', cache: 'no-store', credentials: 'omit', signal,
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
    })
    if (response.status === 404) return
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
  }
}

// Production alert source. It reads the sign-in events Keycloak already keeps. No new event store is made.
//   GET /admin/realms/{realm}/events?user={id}&type=LOGIN
// accessToken() returns a service account token with view-events. It is never stored here.
export class KeycloakSignInAlerts {
  #base
  #realm
  #accessToken
  #fetch
  #max

  constructor({baseUrl, realm, accessToken, fetch = globalThis.fetch, max = 50} = {}) {
    this.#base = httpsBase(baseUrl)
    if (!segment(realm)) throw new TypeError('Geçersiz alan adı')
    if (typeof accessToken !== 'function') throw new TypeError('Geçersiz hizmet anahtarı kaynağı')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    if (!Number.isInteger(max) || max < 1 || max > 500) throw new TypeError('Geçersiz sayfa')
    this.#realm = realm
    this.#accessToken = accessToken
    this.#fetch = fetch
    this.#max = max
  }

  get issuer() { return this.#base + '/realms/' + encodeURIComponent(this.#realm) }

  async alerts({subject, signal} = {}) {
    if (!segment(subject)) throw new TypeError('Geçersiz kullanıcı numarası')
    const token = await this.#accessToken()
    if (typeof token !== 'string' || token === '') throw new Error('Hizmet anahtarı alınamadı')
    const url = new URL(this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + '/events')
    url.searchParams.set('user', subject)
    url.searchParams.set('type', 'LOGIN')
    url.searchParams.set('first', '0')
    url.searchParams.set('max', String(this.#max))
    const response = await this.#fetch(url, {
      method: 'GET', redirect: 'error', cache: 'no-store', signal,
      headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'},
    })
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
    const body = await response.json()
    if (!Array.isArray(body)) throw new Error('Geçersiz uyarı verisi')
    // Keycloak events have no id of their own. The session id and time together name one sign-in.
    // The id is a hash, so the session id itself never reaches the screen.
    return body.map(event => ({
      id: typeof event?.sessionId === 'string' && Number.isSafeInteger(event?.time)
        ? createHash('sha256').update(event.sessionId + ':' + event.time).digest('base64url').slice(0, 22)
        : undefined,
      userId: event?.userId,
      sessionId: event?.sessionId,
      type: event?.type,
      time: event?.time,
    }))
  }
}
