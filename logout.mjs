const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const NO_STORE_HEADERS = Object.freeze({'cache-control': 'no-store'})

const ALGORITHMS = Object.freeze({
  RS256: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  RS384: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  RS512: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  PS256: {
    kty: 'RSA',
    importAlgo: {name: 'RSA-PSS', hash: 'SHA-256'},
    verifyAlgo: {name: 'RSA-PSS', saltLength: 32},
  },
  ES256: {
    kty: 'EC',
    crv: 'P-256',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-256'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-256'},
  },
  ES384: {
    kty: 'EC',
    crv: 'P-384',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-384'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-384'},
  },
  ES512: {
    kty: 'EC',
    crv: 'P-521',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-521'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-512'},
  },
})

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function validateEndpoint(rawUrl, errorMessage, requireRealm = false) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') throw new TypeError(errorMessage)
  let url
  try {
    url = new URL(rawUrl)
  } catch {
    throw new TypeError(errorMessage)
  }
  const allowedOrigin = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
  if (url.username || url.password || url.hash || url.search || !allowedOrigin) {
    throw new TypeError(errorMessage)
  }
  if (requireRealm) {
    if (!/^\/realms\/[^/]+\/?$/.test(url.pathname)) throw new TypeError(errorMessage)
    return url.origin + url.pathname.replace(/\/+$/, '')
  }
  return url.href
}

function decodeBase64Url(segment) {
  if (typeof segment !== 'string' || segment === '' || segment.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error('Geçersiz çıkış bildirimi')
  }
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function decodeJsonPart(segment) {
  let parsed
  try {
    const text = new TextDecoder('utf-8', {fatal: true}).decode(decodeBase64Url(segment))
    parsed = JSON.parse(text)
  } catch {
    throw new Error('Geçersiz çıkış bildirimi')
  }
  if (!isPlainObject(parsed)) throw new Error('Geçersiz çıkış bildirimi')
  return parsed
}

function readHeader(headers, name) {
  if (!headers) return undefined
  if (typeof headers.get === 'function') return headers.get(name) ?? undefined
  if (isPlainObject(headers)) {
    const target = name.toLowerCase()
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() === target && typeof value === 'string') return value
    }
  }
  return undefined
}

async function importSigningJwk(jwk) {
  if (!isPlainObject(jwk)) return null
  if (jwk.use !== undefined && jwk.use !== 'sig') return null
  if (jwk.kty === 'RSA') {
    if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') return null
    const algs = jwk.alg && ALGORITHMS[jwk.alg]?.kty === 'RSA'
      ? [jwk.alg]
      : ['RS256', 'RS384', 'RS512', 'PS256']
    const entries = []
    for (const alg of algs) {
      const spec = ALGORITHMS[alg]
      try {
        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          {kty: 'RSA', n: jwk.n, e: jwk.e},
          spec.importAlgo,
          false,
          ['verify']
        )
        entries.push({kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg, kty: 'RSA', crv: null, cryptoKey})
      } catch {}
    }
    return entries
  }
  if (jwk.kty === 'EC') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return null
    const algs = jwk.alg && ALGORITHMS[jwk.alg]?.kty === 'EC'
      ? [jwk.alg]
      : Object.keys(ALGORITHMS).filter(alg => ALGORITHMS[alg].kty === 'EC' && ALGORITHMS[alg].crv === jwk.crv)
    const entries = []
    for (const alg of algs) {
      const spec = ALGORITHMS[alg]
      if (spec.crv !== jwk.crv) continue
      try {
        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          {kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y},
          spec.importAlgo,
          false,
          ['verify']
        )
        entries.push({kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg, kty: 'EC', crv: jwk.crv, cryptoKey})
      } catch {}
    }
    return entries
  }
  return null
}

// Verifies OIDC Back-Channel Logout 1.0 tokens and closes only matching application sessions.
export class LogoutReceiver {
  #issuer
  #clientId
  #logoutUrl
  #sessionRequired
  #fetch
  #now
  #keys = []
  #seenJti = new Map()
  #clients = new Set()
  #listeners = new Set()
  #received = 0
  #closed = false

  constructor({issuer, clientId, logoutUrl, sessionRequired = true, fetch: fetchImpl, now = () => Date.now()} = {}) {
    this.#issuer = validateEndpoint(issuer, 'Geçersiz kimlik sağlayıcı adresi', true)
    if (typeof clientId !== 'string' || clientId.trim() === '') {
      throw new TypeError('Geçersiz istemci kimliği')
    }
    if (logoutUrl !== undefined) {
      this.#logoutUrl = validateEndpoint(logoutUrl, 'Geçersiz çıkış bildirim adresi', false)
    }
    if (fetchImpl !== undefined && typeof fetchImpl !== 'function') {
      throw new TypeError('Geçersiz ağ istemcisi')
    }
    if (typeof now !== 'function') {
      throw new TypeError('Geçersiz saat kaynağı')
    }
    this.#clientId = clientId
    this.#sessionRequired = Boolean(sessionRequired)
    this.#fetch = fetchImpl
    this.#now = now
  }

  static forClient(realmConfig, clientId, {authServerUrl = 'http://localhost:8080', fetch, now} = {}) {
    if (!isPlainObject(realmConfig) || typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '') {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const client = Array.isArray(realmConfig.clients)
      ? realmConfig.clients.find(entry => entry?.clientId === clientId)
      : undefined
    if (!client || client.enabled === false || client.frontchannelLogout === true) {
      throw new TypeError('İstemci ortak çıkış bildirimi için kayıtlı değil')
    }
    const logoutUrl = client.attributes?.['backchannel.logout.url']
    if (typeof logoutUrl !== 'string' || logoutUrl.trim() === '') {
      throw new TypeError('İstemci çıkış bildirim adresi kayıtlı değil')
    }
    const sessionRequired = client.attributes?.['backchannel.logout.session.required'] !== 'false'
    const base = typeof authServerUrl === 'string' ? authServerUrl.replace(/\/+$/, '') : ''
    const issuer = `${base}/realms/${encodeURIComponent(realmConfig.realm)}`
    return new LogoutReceiver({issuer, clientId, logoutUrl, sessionRequired, fetch, now})
  }

  get issuer() { return this.#issuer }
  get clientId() { return this.#clientId }
  get logoutUrl() { return this.#logoutUrl }
  get sessionRequired() { return this.#sessionRequired }
  get received() { return this.#received }

  attach(target) {
    if (this.#closed) throw new Error('Alıcı kapalı')
    if (!target || typeof target.receiveLogout !== 'function') {
      throw new TypeError('Geçersiz oturum hedefi')
    }
    this.#clients.add(target)
    return () => this.#clients.delete(target)
  }

  subscribe(listener) {
    if (this.#closed) throw new Error('Alıcı kapalı')
    if (typeof listener !== 'function') throw new TypeError('Geçersiz bildirim dinleyicisi')
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  async #loadKeys(force = false) {
    if (!force && this.#keys.length > 0) return this.#keys
    const fetchFn = this.#fetch ?? globalThis.fetch
    if (typeof fetchFn !== 'function') throw new Error('Kimlik doğrulama anahtarları alınamadı')
    let body
    try {
      const response = await fetchFn(`${this.#issuer}/protocol/openid-connect/certs`, {
        headers: {accept: 'application/json'},
      })
      if (!response || !response.ok) throw new Error('certs')
      body = await response.json()
    } catch {
      throw new Error('Kimlik doğrulama anahtarları alınamadı')
    }
    if (!Array.isArray(body?.keys)) throw new Error('Kimlik doğrulama anahtarları alınamadı')
    const imported = []
    for (const jwk of body.keys) {
      const entries = await importSigningJwk(jwk)
      if (entries) imported.push(...entries)
    }
    if (imported.length === 0) throw new Error('Kimlik doğrulama anahtarları alınamadı')
    this.#keys = imported
    return this.#keys
  }

  async #verifySignature(header, signingInput, signature) {
    const spec = ALGORITHMS[header.alg]
    if (!spec) throw new Error('Geçersiz çıkış bildirimi')
    const match = keys => keys.filter(entry =>
      entry.alg === header.alg &&
      entry.kty === spec.kty &&
      (!spec.crv || entry.crv === spec.crv) &&
      (!header.kid || entry.kid === header.kid)
    )
    let candidates = match(await this.#loadKeys(false))
    if (candidates.length === 0) {
      candidates = match(await this.#loadKeys(true))
    }
    for (const entry of candidates) {
      try {
        const ok = await globalThis.crypto.subtle.verify(spec.verifyAlgo, entry.cryptoKey, signature, signingInput)
        if (ok) return
      } catch {}
    }
    throw new Error('Geçersiz çıkış bildirimi')
  }

  async verify(logoutToken) {
    if (this.#closed) throw new Error('Alıcı kapalı')
    if (typeof logoutToken !== 'string') throw new Error('Geçersiz çıkış bildirimi')
    const parts = logoutToken.split('.')
    if (parts.length !== 3) throw new Error('Geçersiz çıkış bildirimi')
    const [rawHeader, rawPayload, rawSignature] = parts
    const header = decodeJsonPart(rawHeader)
    const payload = decodeJsonPart(rawPayload)
    const signature = decodeBase64Url(rawSignature)

    if (typeof header.alg !== 'string' || !Object.hasOwn(ALGORITHMS, header.alg)) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (header.kid !== undefined && (typeof header.kid !== 'string' || header.kid === '')) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (header.typ !== undefined) {
      if (typeof header.typ !== 'string' ||
          !['logout+jwt', 'jwt', 'application/logout+jwt'].includes(header.typ.toLowerCase())) {
        throw new Error('Geçersiz çıkış bildirimi')
      }
    }

    const signingBytes = new TextEncoder().encode(`${rawHeader}.${rawPayload}`)
    await this.#verifySignature(header, signingBytes, signature)

    if (payload.iss !== this.#issuer) throw new Error('Geçersiz çıkış bildirimi')
    const audience = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (audience.length === 0 || audience.some(item => typeof item !== 'string' || item === '') ||
        !audience.includes(this.#clientId)) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if ('nonce' in payload) throw new Error('Geçersiz çıkış bildirimi')
    if (!isPlainObject(payload.events) || !isPlainObject(payload.events[BACKCHANNEL_LOGOUT_EVENT])) {
      throw new Error('Geçersiz çıkış bildirimi')
    }

    const now = Math.floor(this.#now() / 1000)
    if (!Number.isFinite(payload.iat) || payload.iat > now + 60) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (payload.exp !== undefined) {
      if (!Number.isFinite(payload.exp) || payload.exp <= now) {
        throw new Error('Geçersiz çıkış bildirimi')
      }
    } else if (now - payload.iat > 300) {
      throw new Error('Geçersiz çıkış bildirimi')
    }

    const hasSid = typeof payload.sid === 'string' && payload.sid !== ''
    const hasSub = typeof payload.sub === 'string' && payload.sub !== ''
    if ((payload.sid !== undefined && !hasSid) || (payload.sub !== undefined && !hasSub)) {
      throw new Error('Geçersiz çıkış bildirimi')
    }
    if (!hasSid && !hasSub) throw new Error('Geçersiz çıkış bildirimi')
    if (this.#sessionRequired && !hasSid) throw new Error('Geçersiz çıkış bildirimi')

    for (const [jti, expiresAt] of this.#seenJti) {
      if (expiresAt <= now) this.#seenJti.delete(jti)
    }
    if (payload.jti !== undefined) {
      if (typeof payload.jti !== 'string' || payload.jti === '' || this.#seenJti.has(payload.jti)) {
        throw new Error('Geçersiz çıkış bildirimi')
      }
      this.#seenJti.set(payload.jti, payload.exp ?? (now + 300))
    }

    return Object.freeze({
      issuer: this.#issuer,
      clientId: this.#clientId,
      subject: hasSub ? payload.sub : null,
      sessionId: hasSid ? payload.sid : null,
    })
  }

  async notify(logoutToken) {
    const signal = await this.verify(logoutToken)
    if (this.#closed) throw new Error('Alıcı kapalı')
    let closed = 0
    for (const client of [...this.#clients]) {
      if (client.receiveLogout(signal)) closed++
    }
    const notification = Object.freeze({...signal, closed})
    this.#received++
    for (const listener of [...this.#listeners]) listener(notification)
    return notification
  }

  async handle(request) {
    if (this.#closed) return Object.freeze({status: 503, ok: false, headers: NO_STORE_HEADERS})
    if (!request || typeof request !== 'object') {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
    const method = typeof request.method === 'string' ? request.method.toUpperCase() : 'POST'
    if (method !== 'POST') {
      return Object.freeze({status: 405, ok: false, headers: NO_STORE_HEADERS})
    }
    if (this.#logoutUrl !== undefined && request.url !== undefined) {
      let target
      try {
        target = new URL(request.url, this.#logoutUrl).href
      } catch {
        return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
      }
      if (target !== this.#logoutUrl) {
        return Object.freeze({status: 404, ok: false, headers: NO_STORE_HEADERS})
      }
    }
    if (request.headers !== undefined) {
      const contentType = readHeader(request.headers, 'content-type')
      if (typeof contentType !== 'string' ||
          !contentType.toLowerCase().split(';')[0].trim().startsWith('application/x-www-form-urlencoded')) {
        return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
      }
    }
    let rawBody
    try {
      if (typeof request.text === 'function') rawBody = await request.text()
      else if (typeof request.body === 'string') rawBody = request.body
      else if (request.body instanceof URLSearchParams) rawBody = request.body.toString()
      else return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    } catch {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
    const params = new URLSearchParams(rawBody)
    const tokens = params.getAll('logout_token')
    if (tokens.length !== 1 || !tokens[0]) {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
    try {
      const notification = await this.notify(tokens[0])
      return Object.freeze({status: 200, ok: true, headers: NO_STORE_HEADERS, notification})
    } catch {
      return Object.freeze({status: 400, ok: false, headers: NO_STORE_HEADERS})
    }
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#keys = []
    this.#seenJti.clear()
    this.#clients.clear()
    this.#listeners.clear()
  }
}

// Receives Keycloak back-channel logout notices and tells only the matching client.
// It never writes to a connected application's own session store.
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
const INVALID = 'Geçersiz çıkış bildirimi'

const NOT_ALLOWED = 'Yeniden gönderme yetkisi yok'
const NOTHING_PENDING = 'Bekleyen çıkış bildirimi yok'
const NOT_DELIVERED = 'Çıkış bildirimi iletilemedi'

// Keeps one record per notice and application: {issuer, id, clientId, subject, session, status, attempts, until}.
// The notice number (jti) is the id. Status is pending until the application answers, then confirmed.
// A record never holds the logout token. A pending record stays until it is confirmed.
// Another store may be passed to LogoutRelay with the same three methods. They may return promises.
export class MemoryLogoutStore {
  #records = new Map()

  #prune() {
    const now = Date.now()
    for (const [key, record] of this.#records) {
      if (record.until <= now) this.#records.delete(key)
    }
  }

  get(issuer, id, clientId) {
    this.#prune()
    return this.#records.get(JSON.stringify([issuer, id, clientId]))
  }

  save(record) {
    this.#records.set(JSON.stringify([record.issuer, record.id, record.clientId]), Object.freeze({...record}))
  }

  list() {
    this.#prune()
    return [...this.#records.values()]
  }
}

export class LogoutRelay {
  #issuer
  #verify
  #maxTokenAge
  #store
  #authorize
  #answerTimeout
  #clients = new Map()
  #seen = new Map()

  // verify(token, {issuer, audience, maxTokenAge}) comes from the provider library.
  // It must check the signature, the issuer and the audience and return {payload}.
  // answerTimeout is how long, in milliseconds, receive waits for each application to answer.
  // store keeps the delivery records. authorize(request) allows a resend only when it returns true.
  constructor({issuer, verify, maxTokenAge = 120, store = new MemoryLogoutStore(), authorize, answerTimeout = 10000}) {
    const url = new URL(issuer)
    if (url.username || url.password || url.hash || url.search ||
        !/\/realms\/[^/]+$/.test(url.pathname) ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')))) {
      throw new TypeError('Geçersiz sağlayıcı adresi')
    }
    if (typeof verify !== 'function') throw new TypeError('Geçersiz doğrulayıcı')
    if (!Number.isFinite(maxTokenAge) || maxTokenAge <= 0) throw new TypeError('Geçersiz bildirim süresi')
    if (!store || ['get', 'save', 'list'].some(name => typeof store[name] !== 'function')) {
      throw new TypeError('Geçersiz bildirim kaydı deposu')
    }
    if (authorize !== undefined && typeof authorize !== 'function') throw new TypeError('Geçersiz yetki denetimi')
    if (!Number.isFinite(answerTimeout) || answerTimeout <= 0) throw new TypeError('Geçersiz yanıt süresi')
    this.#answerTimeout = answerTimeout
    this.#issuer = url.href
    this.#verify = verify
    this.#maxTokenAge = maxTokenAge
    this.#store = store
    this.#authorize = authorize
  }

  // One listener per Keycloak client. The listener gets {type, issuer, subject, session}
  // and a second value {id, attempt}. The id is the notice number and stays the same on a resend.
  // The returned function marks the client unreachable. Its notices stay pending until it registers again.
  register(clientId, listener) {
    if (typeof clientId !== 'string' || clientId === '' || typeof listener !== 'function') {
      throw new TypeError('Geçersiz istemci')
    }
    if (this.#clients.get(clientId)) throw new Error('İstemci zaten kayıtlı')
    this.#clients.set(clientId, listener)
    return () => { if (this.#clients.get(clientId) === listener) this.#clients.set(clientId, null) }
  }

  async receive(token) {
    const audience = [...this.#clients.keys()]
    if (typeof token !== 'string' || token === '' || audience.length === 0) throw new Error(INVALID)
    let claims
    try {
      claims = (await this.#verify(token, {issuer: this.#issuer, audience, maxTokenAge: this.#maxTokenAge}))?.payload
    } catch {
      throw new Error(INVALID)
    }
    // The library already checked these. Check again so a loose adapter cannot widen the target.
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error(INVALID)
    const events = claims.events
    if (!events || typeof events !== 'object' || !Object.hasOwn(events, LOGOUT_EVENT) ||
        Object.hasOwn(claims, 'nonce') || typeof claims.jti !== 'string' || claims.jti === '') {
      throw new Error(INVALID)
    }
    const subject = typeof claims.sub === 'string' && claims.sub !== '' ? claims.sub : undefined
    const session = typeof claims.sid === 'string' && claims.sid !== '' ? claims.sid : undefined
    if (!subject && !session) throw new Error(INVALID)
    const targets = (Array.isArray(claims.aud) ? claims.aud : [claims.aud])
      .filter(aud => typeof aud === 'string' && this.#clients.has(aud))
    if (targets.length === 0) throw new Error(INVALID)

    const results = await Promise.allSettled([...new Set(targets)].map(clientId =>
      this.#deliver({id: claims.jti, clientId, subject: subject ?? null, session: session ?? null})))
    if (results.some(result => result.status === 'rejected')) throw new Error(NOT_DELIVERED)
    if (results.some(result => result.value === 'pending')) throw new Error('Çıkış bildirimine yanıt bekleniyor')
    return true
  }

  // Sends a pending notice again with the same notice number. Confirmed applications get nothing.
  // request: {id, clientId?} plus whatever authorize needs, for example a verified admin token.
  // Returns {id, sent, pending}. sent lists the applications that answered this time.
  async resend(request) {
    const target = Object.freeze({...request})
    const {id, clientId} = target
    let allowed = false
    try {
      allowed = this.#authorize !== undefined && await this.#authorize(target) === true
    } catch {}
    if (!allowed) throw new Error(NOT_ALLOWED)
    if (typeof id !== 'string' || id === '' ||
        (clientId !== undefined && (typeof clientId !== 'string' || clientId === ''))) {
      throw new TypeError('Geçersiz yeniden gönderme isteği')
    }
    const waiting = (await this.pendingResends()).filter(record =>
      record.id === id && (clientId === undefined || record.clientId === clientId))
    if (waiting.length === 0) throw new Error(NOTHING_PENDING)
    const results = await Promise.allSettled(waiting.map(record => this.#deliver(record)))
    const sent = waiting.filter((_, index) => results[index].status === 'fulfilled' && results[index].value === 'completed').map(record => record.clientId)
    if (sent.length < waiting.length) throw new Error(NOT_DELIVERED)
    const pending = (await this.pendingResends()).filter(record => record.id === id).map(record => record.clientId)
    return {id, sent, pending}
  }

  // Applications that got a notice but have not answered yet: {id, clientId, subject, session, attempts}.
  async pendingResends() {
    return (await this.#store.list())
      .filter(record => record.issuer === this.#issuer && record.status === 'pending' &&
        this.#seen.get(JSON.stringify([record.id, record.clientId]))?.status !== 'pending')
      .map(({id, clientId, subject, session, attempts}) => Object.freeze({id, clientId, subject, session, attempts}))
  }

  // Keycloak may retry a notice and an admin may resend it. Each notice ends a session once.
  #deliver({id, clientId, subject, session}) {
    const now = Date.now()
    for (const [key, delivery] of this.#seen) {
      if (delivery.until <= now) this.#seen.delete(key)
    }
    const key = JSON.stringify([id, clientId])
    const prior = this.#seen.get(key)
    if (prior && prior.status !== 'failed') return this.#answer(prior.pending)
    const delivery = {clientId, subject, session, status: 'pending', until: Infinity}
    const ended = Object.freeze({type: 'session-ended', issuer: this.#issuer, subject: subject ?? undefined, session: session ?? undefined})
    const base = {issuer: this.#issuer, id, clientId, subject, session}
    delivery.pending = (async () => {
      const stored = await this.#store.get(this.#issuer, id, clientId)
      if (stored && (stored.issuer !== this.#issuer || stored.id !== id || stored.clientId !== clientId)) {
        throw new Error(NOT_DELIVERED)
      }
      if (stored?.status === 'confirmed') return
      const attempts = (stored?.attempts ?? 0) + 1
      await this.#store.save({...base, status: 'pending', attempts, until: Infinity})
      const listener = this.#clients.get(clientId)
      if (!listener) throw new Error(NOT_DELIVERED)
      await listener(ended, Object.freeze({id, attempt: attempts}))
      await this.#store.save({...base, status: 'confirmed', attempts, until: Date.now() + this.#maxTokenAge * 1000})
    })().then(() => {
      delivery.status = 'completed'
      delivery.until = Date.now() + this.#maxTokenAge * 1000
    }, error => {
      delivery.status = 'failed'
      delivery.until = Date.now() + this.#maxTokenAge * 1000
      throw error
    })
    this.#seen.set(key, delivery)
    return this.#answer(delivery.pending)
  }

  // Waits for one application's answer, at most answerTimeout milliseconds.
  #answer(pending) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => resolve('pending'), this.#answerTimeout)
      timer.unref?.()
      pending.then(() => { clearTimeout(timer); resolve('completed') }, error => { clearTimeout(timer); reject(error) })
    })
  }

  // Every kept delivery: {clientId, subject, session, status}. Status is pending, completed or failed.
  deliveries() {
    const now = Date.now()
    const list = []
    for (const [key, delivery] of this.#seen) {
      if (delivery.until <= now) { this.#seen.delete(key); continue }
      const {clientId, subject, session, status} = delivery
      list.push(Object.freeze({clientId, subject, session, status}))
    }
    return list
  }

  // Applications that got the notice but have not answered yet.
  pending() { return this.deliveries().filter(item => item.status === 'pending') }

  // Applications that answered. A silent application never appears here.
  completed() { return this.deliveries().filter(item => item.status === 'completed') }
}

const CONTROL_ONLY = /[\u0000-\u001f\u007f]/
const CONTROL_OR_SPACE = /[\u0000-\u001f\u007f\s]/

function encodeBase64Url(bytes) {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function encodeJsonPart(value) {
  return encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)))
}

function cleanPathSegment(value, message, ErrorType = TypeError) {
  if (typeof value !== 'string') throw new ErrorType(message)
  const trimmed = value.trim()
  if (!trimmed || trimmed !== value || trimmed === '.' || trimmed === '..' ||
      trimmed.length > 256 || CONTROL_ONLY.test(trimmed) || /[/?#\\]/.test(trimmed)) {
    throw new ErrorType(message)
  }
  return trimmed
}

function cleanClientId(value, message, ErrorType = TypeError) {
  if (typeof value !== 'string') throw new ErrorType(message)
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 256 || CONTROL_ONLY.test(trimmed)) {
    throw new ErrorType(message)
  }
  return trimmed
}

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

function defaultAppStorage() {
  try { return globalThis.sessionStorage ?? null } catch { return null }
}

function issuerFromClient(client) {
  const base = typeof client?.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
  const realm = typeof client?.realm === 'string' ? client.realm.trim() : ''
  if (!base || !realm) return null
  try {
    return validateEndpoint(`${base}/realms/${encodeURIComponent(realm)}`, 'Geçersiz kimlik sağlayıcı adresi', true)
  } catch {
    return null
  }
}

// Closes only one application's local session without terminating the shared Keycloak SSO session.
// Enforces prompt=login on subsequent sign-in for that application and revokes its prior access tokens.
export class SingleAppLogout {
  static #MARKER_TTL_MS = 24 * 60 * 60 * 1000

  #issuer
  #clientId
  #returnTo
  #logoutTargets
  #navigate
  #storage
  #location
  #tabs
  #onLogout
  #now
  #client = null
  #auth = null
  #restoreClient = null
  #issued = new Map()
  #revoked = new Map()
  #generation = 0
  #reloginRequired = false
  #closed = false

  constructor({
    issuer,
    clientId,
    returnTo,
    logoutTargets = [],
    navigate,
    storage,
    location,
    tabs,
    onLogout,
    now = () => Date.now(),
  } = {}) {
    if (issuer !== undefined) {
      this.#issuer = validateEndpoint(issuer, 'Geçersiz kimlik sağlayıcı adresi', true)
    }
    if (clientId !== undefined) {
      this.#clientId = cleanClientId(clientId, 'Geçersiz istemci kimliği')
    }
    const home = validateEndpoint(returnTo, 'Geçersiz dönüş adresi', false)
    if (!Array.isArray(logoutTargets)) throw new TypeError('Geçersiz çıkış adresleri')
    const extraTargets = logoutTargets.map(target => validateEndpoint(target, 'Geçersiz dönüş adresi', false))
    this.#returnTo = home
    this.#logoutTargets = Object.freeze([...new Set([home, ...extraTargets])])

    if (navigate !== undefined && typeof navigate !== 'function') {
      throw new TypeError('Geçersiz yönlendirici')
    }
    if (storage !== undefined && storage !== null &&
        !['getItem', 'setItem', 'removeItem'].every(name => typeof storage?.[name] === 'function')) {
      throw new TypeError('Geçersiz saklama alanı')
    }
    if (location !== undefined && (typeof location !== 'object' || location === null)) {
      throw new TypeError('Geçersiz adres kaynağı')
    }
    if (tabs !== undefined && tabs !== false && typeof tabs !== 'function') {
      throw new TypeError('Geçersiz sekme kanalı')
    }
    if (onLogout !== undefined && typeof onLogout !== 'function') {
      throw new TypeError('Geçersiz çıkış dinleyicisi')
    }
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')

    this.#navigate = navigate
    this.#storage = storage === undefined ? defaultAppStorage() : storage
    this.#location = location
    this.#tabs = tabs ?? (typeof Window === 'function' && globalThis instanceof Window &&
      typeof globalThis.BroadcastChannel === 'function' ? name => new globalThis.BroadcastChannel(name) : false)
    this.#onLogout = onLogout
    this.#now = now
  }

  static forClient(realmConfig, clientId, {
    authServerUrl = 'http://localhost:8080',
    returnTo,
    logoutTargets,
    ...options
  } = {}) {
    if (!isPlainObject(realmConfig) || typeof realmConfig.realm !== 'string' || realmConfig.realm.trim() === '') {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const targetId = cleanClientId(clientId, 'Geçersiz istemci kimliği')
    const client = Array.isArray(realmConfig.clients)
      ? realmConfig.clients.find(entry => entry?.clientId === targetId)
      : undefined
    if (!client || client.enabled === false) {
      throw new TypeError('İstemci kimlik alanında kayıtlı değil')
    }
    const home = returnTo ?? (Array.isArray(client.redirectUris) ? client.redirectUris[0] : undefined)
    const rawPostLogout = client.attributes?.['post.logout.redirect.uris']
    const resolvedTargets = logoutTargets ?? (typeof rawPostLogout === 'string' && rawPostLogout.trim() !== ''
      ? rawPostLogout.split('##').map(item => item.trim()).filter(item => item && item !== home)
      : [])
    const base = typeof authServerUrl === 'string' ? authServerUrl.replace(/\/+$/, '') : ''
    const issuer = `${base}/realms/${encodeURIComponent(realmConfig.realm)}`
    return new SingleAppLogout({
      ...options,
      issuer,
      clientId: targetId,
      returnTo: home,
      logoutTargets: resolvedTargets,
    })
  }

  get issuer() { return this.#resolvedIssuer() }
  get clientId() { return this.#resolvedClientId() }
  get returnTo() { return this.#returnTo }
  get logoutTargets() { return this.#logoutTargets }
  get reloginRequired() { return this.#reloginRequired || Boolean(this.#readMarker()?.relogin) }

  #resolvedIssuer() {
    return this.#issuer ?? issuerFromClient(this.#client)
  }

  #resolvedClientId() {
    if (this.#clientId !== undefined) return this.#clientId
    return typeof this.#client?.clientId === 'string' && this.#client.clientId.trim() !== ''
      ? this.#client.clientId.trim()
      : null
  }

  #storageKey() {
    const issuer = this.#resolvedIssuer()
    const clientId = this.#resolvedClientId()
    if (!issuer || !clientId) return null
    return `idpass:single-logout:${JSON.stringify([issuer, clientId, this.#returnTo])}`
  }

  #readMarker() {
    const key = this.#storageKey()
    if (!key || !this.#storage) return null
    try {
      const raw = this.#storage.getItem(key)
      if (!raw) return null
      const parsed = JSON.parse(raw)
      const now = this.#now()
      if (!isPlainObject(parsed) || parsed.relogin !== true ||
          !Number.isFinite(parsed.at) || parsed.at > now + 60_000 ||
          now - parsed.at > SingleAppLogout.#MARKER_TTL_MS) {
        this.#storage.removeItem(key)
        return null
      }
      return {relogin: true, pending: parsed.pending === true, at: parsed.at}
    } catch {
      return null
    }
  }

  #writeMarker(pending) {
    const key = this.#storageKey()
    if (!key || !this.#storage) return
    try {
      this.#storage.setItem(key, JSON.stringify({
        relogin: true,
        pending: Boolean(pending),
        at: this.#now(),
      }))
    } catch {}
  }

  #clearMarker() {
    const key = this.#storageKey()
    if (!key || !this.#storage) return
    try { this.#storage.removeItem(key) } catch {}
  }

  #isLoginReturn() {
    const href = (this.#location ?? globalThis.location)?.href
    if (typeof href !== 'string' || !href) return false
    try {
      const url = new URL(href)
      const target = new URL(this.#returnTo)
      if (url.origin !== target.origin || url.pathname !== target.pathname) return false
      return [url.searchParams, new URLSearchParams(url.hash.slice(1))]
        .some(params => Boolean(params.get('state') && params.get('code')))
    } catch {
      return false
    }
  }

  #resolveLogoutTarget(requested) {
    if (typeof requested !== 'string') return this.#returnTo
    try {
      const href = validateEndpoint(requested, 'Geçersiz dönüş adresi', false)
      return this.#logoutTargets.includes(href) ? href : this.#returnTo
    } catch {
      return this.#returnTo
    }
  }

  #pruneRevoked() {
    const now = this.#now()
    for (const [digest, expiresAt] of this.#revoked) {
      if (expiresAt <= now) this.#revoked.delete(digest)
    }
    for (const [digest, expiresAt] of this.#issued) {
      if (expiresAt <= now) this.#issued.delete(digest)
    }
  }

  async #digestOf(kind, value) {
    const bytes = new TextEncoder().encode(`${kind}\0${value}`)
    const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes)
    return encodeBase64Url(new Uint8Array(hash))
  }

  async #collectTokenDigests(targetMap, rawToken, parsedClaims) {
    this.#pruneRevoked()
    const now = this.#now()
    const expSeconds = parsedClaims?.exp
    const until = Number.isFinite(expSeconds) && expSeconds * 1000 > now
      ? expSeconds * 1000 + 60_000
      : now + 3_600_000
    if (typeof rawToken === 'string' && rawToken !== '') {
      targetMap.set(await this.#digestOf('tok', rawToken), until)
      const parts = rawToken.split('.')
      if (parts.length === 3) {
        try {
          const payload = decodeJsonPart(parts[1])
          if (typeof payload.jti === 'string' && payload.jti !== '') {
            targetMap.set(await this.#digestOf('jti', payload.jti), until)
          }
        } catch {}
      }
    }
    if (typeof parsedClaims?.jti === 'string' && parsedClaims.jti !== '') {
      targetMap.set(await this.#digestOf('jti', parsedClaims.jti), until)
    }
  }

  async #trackClientTokens(client) {
    if (!client || typeof client !== 'object') return
    await this.#collectTokenDigests(this.#issued, client.token, client.tokenParsed)
    await this.#collectTokenDigests(this.#issued, client.idToken, client.idTokenParsed)
    await this.#collectTokenDigests(this.#issued, client.refreshToken, client.refreshTokenParsed)
  }

  async #revokeClientTokens(client) {
    this.#pruneRevoked()
    for (const [digest, until] of this.#issued) {
      this.#revoked.set(digest, until)
    }
    this.#issued.clear()
    if (!client || typeof client !== 'object') return
    await this.#collectTokenDigests(this.#revoked, client.token, client.tokenParsed)
    await this.#collectTokenDigests(this.#revoked, client.idToken, client.idTokenParsed)
    await this.#collectTokenDigests(this.#revoked, client.refreshToken, client.refreshTokenParsed)
  }

  #wipeClientTokens(client, {silent = false} = {}) {
    if (!client || typeof client !== 'object') return
    if (!silent) {
      try { client.clearToken?.() } catch {}
    }
    for (const [field, empty] of [
      ['authenticated', false],
      ['token', undefined],
      ['idToken', undefined],
      ['refreshToken', undefined],
      ['tokenParsed', undefined],
      ['idTokenParsed', undefined],
      ['refreshTokenParsed', undefined],
      ['sessionId', undefined],
    ]) {
      try {
        if (client[field] !== empty) client[field] = empty
      } catch {}
    }
  }

  async #announceTabs(issuer, clientId, organization) {
    if (!this.#tabs) return
    const channelName = `idpass:${issuer}#${clientId}`
    const message = organization !== null
      ? {type: 'idpass:state', status: 'guest', organization}
      : {type: 'idpass:state', status: 'guest'}
    let sender
    let probe
    try {
      sender = this.#tabs(channelName)
      probe = this.#tabs(channelName)
      const delivered = new Promise(resolve => {
        const timer = setTimeout(resolve, 25)
        timer.unref?.()
        const done = () => {
          clearTimeout(timer)
          resolve()
        }
        if (probe && typeof probe === 'object') {
          probe.onmessage = done
        } else {
          done()
        }
      })
      sender.postMessage(message)
      await delivered
    } catch {
    } finally {
      if (probe && typeof probe === 'object') probe.onmessage = null
      try { probe?.close?.() } catch {}
      try { sender?.close?.() } catch {}
    }
  }

  bind(client, auth) {
    if (this.#closed) throw new Error('Çıkış denetleyicisi kapalı')
    if (!client || typeof client !== 'object') throw new TypeError('Geçersiz kimlik bağdaştırıcısı')
    if (auth !== undefined && (!auth || typeof auth.start !== 'function' || typeof auth.receive !== 'function')) {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    const clientIssuer = issuerFromClient(client)
    if (this.#issuer !== undefined && clientIssuer !== null && clientIssuer !== this.#issuer) {
      throw new Error('Sağlayıcı adresi eşleşmedi')
    }
    const adapterClientId = typeof client.clientId === 'string' && client.clientId.trim() !== ''
      ? client.clientId.trim()
      : null
    if (this.#clientId !== undefined && adapterClientId !== null && adapterClientId !== this.#clientId) {
      throw new Error('İstemci kimliği eşleşmedi')
    }

    this.#restoreClient?.()
    this.#client = client
    this.#auth = auth ?? null
    if (this.#readMarker()?.relogin) this.#reloginRequired = true
    else if (client.authenticated) {
      this.#trackClientTokens(client).catch(() => {})
    }

    const saved = new Map()
    for (const method of ['init', 'login', 'updateToken']) {
      saved.set(method, {
        own: Object.hasOwn(client, method),
        descriptor: Object.getOwnPropertyDescriptor(client, method),
        fn: typeof client[method] === 'function' ? client[method].bind(client) : null,
      })
    }

    const origInit = saved.get('init').fn
    const origLogin = saved.get('login').fn
    const origUpdateToken = saved.get('updateToken').fn

    client.init = async (options = {}) => {
      const marker = this.#readMarker()
      const mustRelogin = this.#reloginRequired || Boolean(marker?.relogin)
      if (!mustRelogin) {
        const initialized = origInit ? await origInit(options) : false
        if (client.authenticated) await this.#trackClientTokens(client)
        return initialized
      }
      this.#reloginRequired = true
      const cleanOptions = {...options}
      delete cleanOptions.onLoad
      delete cleanOptions.silentCheckSsoRedirectUri
      const allowCallback = marker?.pending === true && this.#isLoginReturn()
      const result = origInit ? await origInit(cleanOptions) : false
      if (allowCallback && client.authenticated === true) {
        this.#reloginRequired = false
        this.#clearMarker()
        await this.#trackClientTokens(client)
        return result
      }
      this.#writeMarker(false)
      this.#wipeClientTokens(client, {silent: true})
      return false
    }

    client.login = async (options = {}) => {
      const marker = this.#readMarker()
      const mustRelogin = this.#reloginRequired || Boolean(marker?.relogin)
      const nextOptions = mustRelogin ? {...options, prompt: 'login'} : options
      if (mustRelogin) {
        this.#reloginRequired = true
        this.#writeMarker(true)
      }
      if (!origLogin) return undefined
      const generation = this.#generation
      try {
        const result = await origLogin(nextOptions)
        if (generation !== this.#generation) {
          await this.#revokeClientTokens(client)
          this.#wipeClientTokens(client, {silent: true})
          throw new Error('Oturum kapatıldı')
        }
        if (client.authenticated === true) {
          this.#reloginRequired = false
          this.#clearMarker()
          await this.#trackClientTokens(client)
        } else if (mustRelogin) {
          this.#writeMarker(false)
        }
        return result
      } catch (error) {
        if (mustRelogin) this.#writeMarker(false)
        throw error
      }
    }

    client.updateToken = async minValidity => {
      if (this.#reloginRequired || this.#readMarker()?.relogin) {
        this.#wipeClientTokens(client, {silent: true})
        throw new Error('invalid_grant')
      }
      if (!origUpdateToken) return false
      const generation = this.#generation
      const result = await origUpdateToken(minValidity)
      if (generation !== this.#generation || this.#reloginRequired) {
        await this.#revokeClientTokens(client)
        this.#wipeClientTokens(client, {silent: true})
        throw new Error('invalid_grant')
      }
      if (client.authenticated) await this.#trackClientTokens(client)
      return result
    }

    this.#restoreClient = () => {
      for (const [method, entry] of saved) {
        if (entry.own && entry.descriptor) {
          Object.defineProperty(client, method, entry.descriptor)
        } else {
          delete client[method]
        }
      }
      this.#restoreClient = null
    }
    return this
  }

  async isTokenRevoked(token) {
    if (typeof token !== 'string' || token.trim() === '') return true
    this.#pruneRevoked()
    if (this.#revoked.has(await this.#digestOf('tok', token))) return true
    const parts = token.split('.')
    if (parts.length === 3) {
      try {
        const payload = decodeJsonPart(parts[1])
        if (typeof payload.jti === 'string' && payload.jti !== '' &&
            this.#revoked.has(await this.#digestOf('jti', payload.jti))) {
          return true
        }
      } catch {}
    }
    return false
  }

  async authorizeToken(token, verifySignature) {
    if (this.#closed) throw new Error('Çıkış denetleyicisi kapalı')
    if (typeof verifySignature !== 'function') {
      throw new TypeError('Geçersiz belirteç doğrulayıcı')
    }
    if (typeof token !== 'string' || token.trim() === '' || await this.isTokenRevoked(token)) {
      throw new Error('Oturum kapatıldı')
    }
    let verified
    try {
      verified = await verifySignature(token)
    } catch {
      throw new Error('Geçersiz erişim belirteci')
    }
    const payload = isPlainObject(verified?.payload) ? verified.payload : verified
    const expectedIssuer = this.#resolvedIssuer()
    const expectedClientId = this.#resolvedClientId()
    if (!isPlainObject(payload) || !expectedIssuer || !expectedClientId ||
        payload.iss !== expectedIssuer || payload.azp !== expectedClientId ||
        (payload.typ !== undefined && payload.typ !== 'Bearer') ||
        typeof payload.sub !== 'string' || payload.sub === '') {
      throw new Error('Geçersiz erişim belirteci')
    }
    const nowSeconds = Math.floor(this.#now() / 1000)
    if (!Number.isFinite(payload.exp) || payload.exp <= nowSeconds) {
      throw new Error('Geçersiz erişim belirteci')
    }
    if (typeof payload.jti === 'string' && payload.jti !== '' &&
        this.#revoked.has(await this.#digestOf('jti', payload.jti))) {
      throw new Error('Oturum kapatıldı')
    }
    if (this.#reloginRequired || this.#readMarker()?.relogin) {
      throw new Error('Oturum kapatıldı')
    }
    return Object.freeze({
      issuer: expectedIssuer,
      clientId: expectedClientId,
      subject: payload.sub,
    })
  }

  async logout(requested) {
    if (this.#closed) throw new Error('Çıkış denetleyicisi kapalı')
    const redirectUri = this.#resolveLogoutTarget(requested)
    this.#generation++
    this.#reloginRequired = true

    const client = this.#client
    const auth = this.#auth
    const issuer = this.#resolvedIssuer()
    const clientId = this.#resolvedClientId()
    const identity = auth?.identity
    const subject = identity?.subject ??
      (typeof client?.tokenParsed?.sub === 'string' && client.tokenParsed.sub ? client.tokenParsed.sub : undefined) ??
      (typeof client?.idTokenParsed?.sub === 'string' && client.idTokenParsed.sub ? client.idTokenParsed.sub : undefined)
    const session = (typeof client?.tokenParsed?.sid === 'string' && client.tokenParsed.sid ? client.tokenParsed.sid : undefined) ??
      (typeof client?.idTokenParsed?.sid === 'string' && client.idTokenParsed.sid ? client.idTokenParsed.sid : undefined) ??
      (typeof client?.tokenParsed?.session_state === 'string' && client.tokenParsed.session_state ? client.tokenParsed.session_state : undefined) ??
      (typeof client?.sessionId === 'string' && client.sessionId ? client.sessionId : undefined)
    const rawTenant = identity?.organization ?? client?.tokenParsed?.idp_tenant ?? client?.idTokenParsed?.idp_tenant
    const organization = typeof rawTenant === 'string' && rawTenant.trim() && rawTenant.trim() !== 'default'
      ? rawTenant.trim()
      : null

    const hadSession = Boolean(
      auth?.state?.authenticated ||
      identity ||
      client?.authenticated ||
      client?.token ||
      client?.idToken ||
      client?.refreshToken
    )

    if (issuer && clientId) this.#writeMarker(false)
    await this.#revokeClientTokens(client)

    let notifiedAuth = false
    if (auth && typeof auth.receive === 'function' && issuer && subject) {
      notifiedAuth = auth.receive({
        type: 'session-ended',
        issuer,
        subject,
        ...(session ? {session} : {}),
      }) === true
    }
    if (client) {
      this.#wipeClientTokens(client, {silent: notifiedAuth})
    }
    if (hadSession && issuer && clientId) {
      await this.#announceTabs(issuer, clientId, organization)
    }
    if (this.#onLogout) {
      await this.#onLogout(Object.freeze({
        issuer: issuer ?? null,
        clientId: clientId ?? null,
        redirectUri,
      }))
    }
    if (this.#navigate) {
      await this.#navigate(redirectUri)
    }
    return Object.freeze({
      status: 'guest',
      authenticated: false,
      reason: 'signed-out',
      relogin: true,
      redirectUri,
    })
  }

  close() {
    if (this.#closed) return
    this.#closed = true
    this.#restoreClient?.()
    this.#client = null
    this.#auth = null
    this.#issued.clear()
    this.#revoked.clear()
  }
}
