import {BACKCHANNEL_LOGOUT_EVENT, ALGORITHMS, isPlainObject, validateEndpoint, CONTROL_ONLY, encodeBase64Url, encodeJsonPart, cleanPathSegment, cleanClientId} from './logout-tokens.mjs'

const CONTROL_OR_SPACE = /[\u0000-\u001f\u007f\s]/

function cleanOrganization(value, message = 'Geçersiz kurum kimliği', ErrorType = TypeError) {
  if (value === undefined || value === null) return null
  if (typeof value !== 'string') throw new ErrorType(message)
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 128 || CONTROL_OR_SPACE.test(trimmed)) {
    throw new ErrorType(message)
  }
  return trimmed
}

function parseSessionClients(rawClients) {
  if (rawClients === undefined || rawClients === null) return []
  let candidates
  if (isPlainObject(rawClients)) {
    candidates = Object.values(rawClients)
  } else if (Array.isArray(rawClients)) {
    candidates = rawClients.map(item => isPlainObject(item) ? item.clientId : item)
  } else {
    throw new Error('Geçersiz oturum yanıtı')
  }
  const unique = new Set()
  for (const candidate of candidates) {
    if (candidate === undefined || candidate === null) continue
    unique.add(cleanClientId(candidate, 'Geçersiz oturum yanıtı', Error))
  }
  return [...unique]
}

// Reads a closed account and its attached active sessions from Keycloak 26 Admin REST API.
// Keeps Keycloak HTTP access strictly separate from application notification routing and UI state.
export class KeycloakClosedAccountSessions {
  #base
  #realm
  #issuer
  #token
  #fetch

  constructor({url, realm, token, fetch: fetchImpl = globalThis.fetch} = {}) {
    if (typeof url !== 'string' || url.trim() === '') {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    let parsed
    try {
      parsed = new URL(url)
    } catch {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    const allowedOrigin = parsed.protocol === 'https:' ||
      (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'))
    if (parsed.username || parsed.password || parsed.hash || parsed.search || !allowedOrigin) {
      throw new TypeError('Geçersiz kimlik sunucusu adresi')
    }
    const cleanRealm = cleanPathSegment(realm, 'Geçersiz kimlik alanı')
    if (typeof token !== 'function') throw new TypeError('Geçersiz erişim anahtarı sağlayıcı')
    if (typeof fetchImpl !== 'function') throw new TypeError('Geçersiz ağ istemcisi')
    this.#base = parsed.origin + parsed.pathname.replace(/\/+$/, '')
    this.#realm = cleanRealm
    this.#issuer = `${this.#base}/realms/${encodeURIComponent(cleanRealm)}`
    this.#token = token
    this.#fetch = fetchImpl
  }

  get issuer() { return this.#issuer }

  async #request(method, path) {
    const bearer = await this.#token()
    if (typeof bearer !== 'string' || bearer.trim() === '' || CONTROL_OR_SPACE.test(bearer)) {
      throw new Error('Kimlik sağlayıcı yetkisi alınamadı')
    }
    let response
    try {
      response = await this.#fetch(`${this.#base}/admin/realms/${encodeURIComponent(this.#realm)}${path}`, {
        method,
        redirect: 'error',
        credentials: 'omit',
        cache: 'no-store',
        headers: {
          authorization: `Bearer ${bearer}`,
          accept: 'application/json',
        },
      })
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (response?.status === 401 || response?.status === 403) {
      throw new Error('Kimlik sağlayıcı izin vermedi')
    }
    if (response?.status === 404) {
      if (method === 'DELETE') return null
      throw new Error('Kullanıcı bulunamadı')
    }
    if (!response?.ok) throw new Error('Kimlik sağlayıcı yanıt vermedi')
    if (method !== 'GET') return null
    try {
      return await response.json()
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
  }

  async find(account) {
    if (!isPlainObject(account) || typeof account.issuer !== 'string' || account.issuer.trim() === '') {
      throw new TypeError('Geçersiz hesap kimliği')
    }
    if (account.issuer !== this.#issuer) {
      throw new Error('Sağlayıcı adresi eşleşmedi')
    }
    const subject = cleanPathSegment(account.subject, 'Geçersiz kullanıcı numarası')
    const user = await this.#request('GET', `/users/${encodeURIComponent(subject)}`)
    if (!isPlainObject(user) || user.id !== subject || typeof user.enabled !== 'boolean') {
      throw new Error('Geçersiz kullanıcı yanıtı')
    }
    if (user.enabled !== false) {
      throw new Error('Hesap kapalı değil')
    }

    let organization = null
    const rawTenant = user.attributes?.idp_tenant
    if (rawTenant !== undefined && rawTenant !== null) {
      if (Array.isArray(rawTenant)) {
        if (rawTenant.length > 1) throw new Error('Geçersiz kullanıcı yanıtı')
        if (rawTenant.length === 1) {
          organization = cleanOrganization(rawTenant[0], 'Geçersiz kullanıcı yanıtı', Error)
        }
      } else if (typeof rawTenant === 'string') {
        organization = cleanOrganization(rawTenant, 'Geçersiz kullanıcı yanıtı', Error)
      } else {
        throw new Error('Geçersiz kullanıcı yanıtı')
      }
    }

    const rawSessions = await this.#request('GET', `/users/${encodeURIComponent(subject)}/sessions`)
    if (!Array.isArray(rawSessions)) throw new Error('Geçersiz oturum yanıtı')

    const merged = new Map()
    for (const entry of rawSessions) {
      if (!isPlainObject(entry)) throw new Error('Geçersiz oturum yanıtı')
      const sessionId = cleanPathSegment(entry.id, 'Geçersiz oturum yanıtı', Error)
      if (entry.userId !== undefined && entry.userId !== subject) {
        throw new Error('Geçersiz oturum yanıtı')
      }
      const clients = parseSessionClients(entry.clients)
      const existing = merged.get(sessionId)
      if (existing) {
        for (const clientId of clients) existing.add(clientId)
      } else {
        merged.set(sessionId, new Set(clients))
      }
    }

    const sessions = [...merged.entries()].map(([sessionId, clients]) => Object.freeze({
      sessionId,
      clients: Object.freeze([...clients]),
    }))

    return Object.freeze({
      issuer: this.#issuer,
      subject,
      organization,
      sessions: Object.freeze(sessions),
    })
  }

  async endSession(sessionId) {
    const id = cleanPathSegment(sessionId, 'Geçersiz oturum kimliği')
    await this.#request('DELETE', `/sessions/${encodeURIComponent(id)}`)
  }
}

function createLogoutTokenSigner({sign, signingKey}) {
  if (sign !== undefined && signingKey !== undefined) {
    throw new TypeError('Geçersiz çıkış bildirimi imzalayıcısı')
  }
  if (sign !== undefined) {
    if (typeof sign !== 'function') throw new TypeError('Geçersiz çıkış bildirimi imzalayıcısı')
    return async claims => {
      const token = await sign(claims)
      if (typeof token !== 'string' || token.split('.').length !== 3) {
        throw new Error('Çıkış bildirimi imzalanamadı')
      }
      return token
    }
  }
  if (signingKey === undefined || signingKey === null || typeof signingKey !== 'object') {
    throw new TypeError('Geçersiz çıkış bildirimi imzalayıcısı')
  }
  const wrapped = isPlainObject(signingKey) && ('privateKey' in signingKey || 'key' in signingKey)
  const cryptoKey = wrapped ? (signingKey.privateKey ?? signingKey.key) : signingKey
  const alg = wrapped && signingKey.alg !== undefined ? signingKey.alg : 'RS256'
  const kid = wrapped ? signingKey.kid : undefined
  if (typeof alg !== 'string' || !Object.hasOwn(ALGORITHMS, alg)) {
    throw new TypeError('Geçersiz çıkış bildirimi imzalayıcısı')
  }
  if (!cryptoKey || typeof cryptoKey !== 'object' || cryptoKey.type !== 'private') {
    throw new TypeError('Geçersiz çıkış bildirimi imzalayıcısı')
  }
  if (kid !== undefined && (typeof kid !== 'string' || kid === '' || CONTROL_ONLY.test(kid))) {
    throw new TypeError('Geçersiz çıkış bildirimi imzalayıcısı')
  }
  const spec = ALGORITHMS[alg]
  const headerSegment = encodeJsonPart({
    alg,
    typ: 'logout+jwt',
    ...(kid !== undefined ? {kid} : {}),
  })
  return async ({issuer, clientId, subject, sessionId, issuedAt, expiresAt, jti}) => {
    const payloadSegment = encodeJsonPart({
      iss: issuer,
      sub: subject,
      aud: clientId,
      iat: issuedAt,
      exp: expiresAt,
      jti,
      ...(sessionId ? {sid: sessionId} : {}),
      events: {[BACKCHANNEL_LOGOUT_EVENT]: {}},
    })
    const signingInput = `${headerSegment}.${payloadSegment}`
    const signature = await globalThis.crypto.subtle.sign(
      spec.verifyAlgo,
      cryptoKey,
      new TextEncoder().encode(signingInput)
    )
    return `${signingInput}.${encodeBase64Url(new Uint8Array(signature))}`
  }
}

// Finds active sessions of a closed account and dispatches per-application OIDC Back-Channel Logout 1.0 notices.
// Enforces organization boundaries so another organization's application never receives a notice,
// and makes a single attempt per target session without retrying failed deliveries.
export class AccountClosureNotifier {
  #issuer
  #sessions
  #targets = new Map()
  #sign
  #fetch
  #now
  #tokenLifetime
  #listeners = new Set()
  #closed = false

  constructor({
    issuer,
    sessions,
    targets,
    signingKey,
    sign,
    fetch: fetchImpl,
    now = () => Date.now(),
    tokenLifetime = 120,
  } = {}) {
    this.#issuer = validateEndpoint(issuer, 'Geçersiz kimlik sağlayıcı adresi', true)
    if (!sessions || typeof sessions.find !== 'function' ||
        (sessions.issuer !== undefined && sessions.issuer !== this.#issuer)) {
      throw new TypeError('Geçersiz oturum kaynağı')
    }
    if (!Array.isArray(targets) || targets.length === 0) {
      throw new TypeError('Geçersiz bildirim hedefleri')
    }
    for (const entry of targets) {
      if (!isPlainObject(entry)) throw new TypeError('Geçersiz bildirim hedefi')
      const clientId = cleanClientId(entry.clientId, 'Geçersiz istemci kimliği')
      if (this.#targets.has(clientId)) throw new TypeError('İstemci zaten kayıtlı')
      const logoutUrl = validateEndpoint(entry.logoutUrl, 'Geçersiz çıkış bildirim adresi', false)
      const sessionRequired = entry.sessionRequired === undefined ? true : Boolean(entry.sessionRequired)
      const organization = cleanOrganization(entry.organization)
      this.#targets.set(clientId, Object.freeze({
        clientId,
        logoutUrl,
        sessionRequired,
        organization,
      }))
    }
    this.#sign = createLogoutTokenSigner({sign, signingKey})
    if (fetchImpl !== undefined && typeof fetchImpl !== 'function') {
      throw new TypeError('Geçersiz ağ istemcisi')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    if (!Number.isFinite(tokenLifetime) || tokenLifetime <= 0 || tokenLifetime > 300) {
      throw new TypeError('Geçersiz bildirim süresi')
    }
    this.#sessions = sessions
    this.#fetch = fetchImpl
    this.#now = now
    this.#tokenLifetime = tokenLifetime
  }

  static forRealm(realmConfig, {
    authServerUrl = 'http://localhost:8080',
    sessions,
    targets: extraTargets = [],
    organizations = {},
    signingKey,
    sign,
    fetch,
    now,
    tokenLifetime,
  } = {}) {
    if (!isPlainObject(realmConfig) || typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '') {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    if (!isPlainObject(organizations)) throw new TypeError('Geçersiz kurum eşlemesi')
    if (!Array.isArray(extraTargets)) throw new TypeError('Geçersiz bildirim hedefleri')

    const orgByClient = new Map()
    for (const [rawClientId, rawOrg] of Object.entries(organizations)) {
      const clientId = cleanClientId(rawClientId, 'Geçersiz istemci kimliği')
      orgByClient.set(clientId, cleanOrganization(rawOrg))
    }

    const targets = []
    for (const client of Array.isArray(realmConfig.clients) ? realmConfig.clients : []) {
      if (!isPlainObject(client) || client.enabled === false || client.frontchannelLogout === true) continue
      const logoutUrl = client.attributes?.['backchannel.logout.url']
      if (typeof logoutUrl !== 'string' || logoutUrl.trim() === '') continue
      const clientId = cleanClientId(client.clientId, 'Geçersiz istemci kimliği')
      const organization = orgByClient.has(clientId)
        ? orgByClient.get(clientId)
        : (client.attributes?.['idpass.organization'] ?? client.attributes?.['idp_tenant'] ?? null)
      targets.push({
        clientId,
        logoutUrl,
        sessionRequired: client.attributes?.['backchannel.logout.session.required'] !== 'false',
        organization,
      })
    }

    for (const extra of extraTargets) {
      if (!isPlainObject(extra)) throw new TypeError('Geçersiz bildirim hedefi')
      const clientId = cleanClientId(extra.clientId, 'Geçersiz istemci kimliği')
      const organization = extra.organization !== undefined
        ? extra.organization
        : (orgByClient.has(clientId) ? orgByClient.get(clientId) : null)
      targets.push({...extra, clientId, organization})
    }

    const base = typeof authServerUrl === 'string' ? authServerUrl.replace(/\/+$/, '') : ''
    const issuer = `${base}/realms/${encodeURIComponent(realmConfig.realm)}`
    return new AccountClosureNotifier({
      issuer,
      sessions,
      targets,
      signingKey,
      sign,
      fetch,
      now,
      ...(tokenLifetime !== undefined ? {tokenLifetime} : {}),
    })
  }

  get issuer() { return this.#issuer }
  get targets() { return Object.freeze([...this.#targets.values()]) }

  subscribe(listener) {
    if (this.#closed) throw new Error('Bildirici kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz bildirim dinleyicisi')
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  async notify(account) {
    if (this.#closed) throw new Error('Bildirici kapalı')
    if (!isPlainObject(account) || typeof account.issuer !== 'string' || account.issuer.trim() === '') {
      throw new TypeError('Geçersiz hesap kimliği')
    }
    if (account.issuer !== this.#issuer) {
      throw new Error('Sağlayıcı adresi eşleşmedi')
    }
    const subject = cleanPathSegment(account.subject, 'Geçersiz kullanıcı numarası')
    const expectedOrg = cleanOrganization(account.organization)

    const closed = await this.#sessions.find({issuer: this.#issuer, subject})
    if (this.#closed) throw new Error('Bildirici kapalı')
    if (!isPlainObject(closed) || closed.issuer !== this.#issuer ||
        closed.subject !== subject || !Array.isArray(closed.sessions)) {
      throw new Error('Geçersiz oturum yanıtı')
    }
    const accountOrg = cleanOrganization(closed.organization, 'Geçersiz oturum yanıtı', Error)
    if (expectedOrg !== null && accountOrg !== expectedOrg) {
      throw new Error('Kurum kimliği eşleşmedi')
    }

    const uniqueSessions = new Set()
    const plannedKeys = new Set()
    const planned = []
    const statsByClient = new Map()

    for (const entry of closed.sessions) {
      if (!isPlainObject(entry)) throw new Error('Geçersiz oturum yanıtı')
      const sessionId = cleanPathSegment(entry.sessionId ?? entry.id, 'Geçersiz oturum yanıtı', Error)
      uniqueSessions.add(sessionId)
      const clients = parseSessionClients(entry.clients)
      for (const clientId of clients) {
        const target = this.#targets.get(clientId)
        if (!target) continue
        if (target.organization !== null && target.organization !== accountOrg) continue
        const pairKey = `${target.clientId}\n${sessionId}`
        if (plannedKeys.has(pairKey)) continue
        plannedKeys.add(pairKey)
        let stats = statsByClient.get(target.clientId)
        if (!stats) {
          stats = {clientId: target.clientId, sessions: 0, sent: 0, failed: 0}
          statsByClient.set(target.clientId, stats)
        }
        stats.sessions++
        planned.push({target, sessionId, stats})
      }
    }

    const fetchFn = this.#fetch ?? globalThis.fetch
    if (planned.length > 0 && typeof fetchFn !== 'function') {
      throw new Error('Ağ istemcisi bulunamadı')
    }

    let sent = 0
    let failed = 0
    for (const {target, sessionId, stats} of planned) {
      const issuedAt = Math.floor(this.#now() / 1000)
      const expiresAt = issuedAt + this.#tokenLifetime
      const jti = globalThis.crypto.randomUUID()
      let delivered = false
      try {
        const logoutToken = await this.#sign({
          issuer: this.#issuer,
          clientId: target.clientId,
          subject,
          sessionId,
          issuedAt,
          expiresAt,
          jti,
        })
        const response = await fetchFn(target.logoutUrl, {
          method: 'POST',
          redirect: 'error',
          credentials: 'omit',
          cache: 'no-store',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            'cache-control': 'no-store',
          },
          body: new URLSearchParams({logout_token: logoutToken}).toString(),
        })
        delivered = Boolean(response && response.ok)
      } catch {
        delivered = false
      }
      if (delivered) {
        sent++
        stats.sent++
      } else {
        failed++
        stats.failed++
      }
    }

    const summary = Object.freeze({
      issuer: this.#issuer,
      subject,
      organization: accountOrg,
      sessions: uniqueSessions.size,
      targets: statsByClient.size,
      sent,
      failed,
      deliveries: Object.freeze([...statsByClient.values()].map(item => Object.freeze({...item}))),
    })
    for (const listener of [...this.#listeners]) listener(summary)
    return summary
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#targets.clear()
    this.#listeners.clear()
  }
}
