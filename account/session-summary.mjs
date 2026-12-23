// Shows the account owner which applications hold a session, grouped by application.
// The owner comes only from a verified Keycloak access token. A subject named by the caller must be the same one.
// No session id, token or key leaves this module. Sessions of any other account are left out.

const SEGMENT = /^[A-Za-z0-9._~-]+$/
// A client id or label must be printable and short. Control characters are refused.
const TEXT = /^[^\u0000-\u001f\u007f]{1,255}$/
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')

function segment(value) {
  return typeof value === 'string' && SEGMENT.test(value) && value !== '.' && value !== '..'
}

function text(value) {
  return typeof value === 'string' && TEXT.test(value) && value.trim() !== ''
}

function millis(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= MAX_MS
}

// A broken record means a broken provider. The whole answer is refused instead of guessed.
function bad() {
  return new Error('Geçersiz oturum verisi')
}

// provider.sessions({issuer, subject, signal}) is the server's trusted Keycloak connection.
// It resolves to an array of sessions:
//   {userId, lastAccess, clients: [{clientId, name?}], device?: {id?, label?, mobile?}}
// lastAccess is in milliseconds. userId is the Keycloak user the session belongs to.
export class AccountSessionSummary {
  #verify
  #provider
  #issuer
  #audience

  constructor({verifyAccessToken, provider, audience} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (!provider || typeof provider !== 'object' || typeof provider.issuer !== 'string' || provider.issuer === '' ||
        typeof provider.sessions !== 'function') {
      throw new TypeError('Geçersiz oturum bağlantısı')
    }
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    this.#verify = verifyAccessToken
    this.#provider = provider
    this.#issuer = provider.issuer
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
    // Only the first-party account client uses the realm user ID as its subject.
    // External apps receive pairwise subjects, even when the audience matches.
    if (claims.azp !== this.#audience || !audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    if (!segment(claims.sub)) throw new Error('Oturum doğrulanamadı')
    if (input.subject !== undefined && input.subject !== claims.sub) throw new Error('Başka hesap için işlem yapılamaz')
    return claims.sub
  }

  // input is {token, subject?, signal?}. Resolves to {issuer, subject, applications}.
  // applications: [{clientId, name, lastActivity, devices: [{label, mobile, lastActivity}]}]
  async list(input) {
    const subject = await this.#caller(input)
    const issuer = this.#issuer
    let sessions
    try {
      sessions = await this.#provider.sessions(Object.freeze({issuer, subject, signal: input.signal}))
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (!Array.isArray(sessions)) throw bad()

    const groups = new Map()
    for (const session of sessions) {
      if (!session || typeof session !== 'object' || !segment(session.userId)) throw bad()
      // Only the verified owner's sessions are shown. Another account's device is never listed.
      if (session.userId !== subject) continue
      if (!millis(session.lastAccess) || !Array.isArray(session.clients)) throw bad()
      const device = session.device
      if (device !== undefined && device !== null && typeof device !== 'object') throw bad()
      if (device?.label !== undefined && !text(device.label)) throw bad()
      if (device?.id !== undefined && !text(device.id)) throw bad()
      if (device?.mobile !== undefined && typeof device.mobile !== 'boolean') throw bad()
      const label = device?.label ?? 'Bilinmeyen cihaz'
      const mobile = device?.mobile === true

      for (const client of session.clients) {
        if (!client || typeof client !== 'object' || !text(client.clientId)) throw bad()
        if (client.name !== undefined && client.name !== null && !text(client.name)) throw bad()
        let group = groups.get(client.clientId)
        if (!group) {
          group = {clientId: client.clientId, name: client.name || client.clientId, lastActivity: 0, devices: new Map()}
          groups.set(client.clientId, group)
        }
        // A device the provider names twice is shown once with its latest activity.
        // A session without a device id counts as its own device. The key is local and never returned.
        const key = device?.id !== undefined ? 'd:' + device.id : 's:' + group.devices.size
        const known = group.devices.get(key)
        if (!known || known.lastActivity < session.lastAccess) {
          group.devices.set(key, {label, mobile, lastActivity: session.lastAccess})
        }
        if (group.lastActivity < session.lastAccess) group.lastActivity = session.lastAccess
      }
    }

    const applications = [...groups.values()]
      .sort((a, b) => b.lastActivity - a.lastActivity || (a.clientId < b.clientId ? -1 : 1))
      .map(group => Object.freeze({
        clientId: group.clientId,
        name: group.name,
        lastActivity: new Date(group.lastActivity).toISOString(),
        devices: Object.freeze([...group.devices.values()]
          .sort((a, b) => b.lastActivity - a.lastActivity)
          .map(entry => Object.freeze({
            label: entry.label, mobile: entry.mobile, lastActivity: new Date(entry.lastActivity).toISOString(),
          }))),
      }))
    return Object.freeze({issuer, subject, applications: Object.freeze(applications)})
  }
}

// Production provider. It reads the user's sessions from the Keycloak 26 Admin REST API:
//   GET /admin/realms/{realm}/users/{id}/sessions
// accessToken() returns a service account token that may view users. It is never stored here.
// Keycloak's admin answer names no browser or system, so each session is shown as an unknown device.
export class KeycloakAdminSessions {
  #base
  #realm
  #accessToken
  #fetch

  constructor({baseUrl, realm, accessToken, fetch = globalThis.fetch} = {}) {
    if (typeof baseUrl !== 'string') throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
    const url = new URL(baseUrl)
    if (url.username || url.password || url.search || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
      throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
    }
    if (!segment(realm)) throw new TypeError('Geçersiz alan adı')
    if (typeof accessToken !== 'function') throw new TypeError('Geçersiz hizmet anahtarı kaynağı')
    if (typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#base = url.origin + url.pathname.replace(/\/+$/, '')
    this.#realm = realm
    this.#accessToken = accessToken
    this.#fetch = fetch
  }

  get issuer() { return this.#base + '/realms/' + encodeURIComponent(this.#realm) }

  async sessions({subject, signal} = {}) {
    if (!segment(subject)) throw new TypeError('Geçersiz kullanıcı numarası')
    const token = await this.#accessToken()
    if (typeof token !== 'string' || token === '') throw new Error('Hizmet anahtarı alınamadı')
    const response = await this.#fetch(
      this.#base + '/admin/realms/' + encodeURIComponent(this.#realm) + '/users/' + encodeURIComponent(subject) + '/sessions',
      {method: 'GET', redirect: 'error', cache: 'no-store', signal,
        headers: {Authorization: 'Bearer ' + token, Accept: 'application/json'}},
    )
    // A missing user has no sessions to show.
    if (response.status === 404) return []
    if (!response.ok) throw new Error('Kimlik sağlayıcı isteği tamamlamadı')
    const body = await response.json()
    if (!Array.isArray(body)) throw new Error('Geçersiz oturum verisi')
    // clients is a map of internal client id to public client id. Only the public id is kept.
    return body.map(session => ({
      userId: session?.userId,
      lastAccess: session?.lastAccess,
      clients: session?.clients && typeof session.clients === 'object' && !Array.isArray(session.clients)
        ? Object.values(session.clients).map(clientId => ({clientId}))
        : session?.clients,
    }))
  }
}
